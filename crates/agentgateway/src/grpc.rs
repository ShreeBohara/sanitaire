//! Unary gRPC over cleartext HTTP/2 (h2c), which is all ExtMcp uses: a call is a `POST` of one
//! length-prefixed protobuf message to `/<service>/<method>`, and its answer is one such message
//! followed by a `grpc-status` trailer. Compressed messages and streams of several messages are
//! refused rather than half-supported.

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{BufMut as _, Bytes, BytesMut};
use http_body_util::{BodyExt as _, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Body, Frame, Incoming},
    header::{CONTENT_TYPE, HeaderValue},
    server::conn::http2,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};

/// The largest message accepted or sent, in bytes: the gateway's own limit on what a server may
/// return.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// gRPC status codes this server sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Success.
    Ok = 0,
    /// The message could not be decoded.
    InvalidArgument = 3,
    /// Too large.
    ResourceExhausted = 8,
    /// No such method, or a feature this server does not have.
    Unimplemented = 12,
    /// The handler failed.
    Internal = 13,
}

/// A failed call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Its code.
    pub code: Code,
    /// What went wrong.
    pub message: String,
}

impl Status {
    /// A failure with `code` and `message`.
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What answers calls: given the method's name (the path's last segment) and the request message,
/// the response message.
pub trait Handler: Send + Sync + 'static {
    /// Answers one call.
    fn call(
        &self,
        method: &str,
        message: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send;
}

/// A message in gRPC's framing: an uncompressed flag, its length, and the message.
#[must_use]
pub fn frame(message: &[u8]) -> Bytes {
    let mut framed = BytesMut::with_capacity(5 + message.len());
    framed.put_u8(0);
    framed.put_u32(u32::try_from(message.len()).unwrap_or(u32::MAX));
    framed.put_slice(message);
    framed.freeze()
}

/// The one message a unary call's body carries.
///
/// # Errors
/// Fails if the body is not exactly one uncompressed message.
pub fn unframe(body: &[u8]) -> Result<Bytes, Status> {
    let Some((head, rest)) = body.split_first_chunk::<5>() else {
        return Err(Status::new(
            Code::InvalidArgument,
            "the body holds no message",
        ));
    };
    if head[0] != 0 {
        return Err(Status::new(
            Code::Unimplemented,
            "compressed messages are not supported",
        ));
    }
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if length != rest.len() {
        return Err(Status::new(
            Code::InvalidArgument,
            "a unary call carries exactly one message",
        ));
    }
    Ok(Bytes::copy_from_slice(rest))
}

/// `grpc-message` is percent-encoded: printable ASCII other than `%` goes as is.
fn percent_encode(message: &str) -> String {
    let mut encoded = String::with_capacity(message.len());
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// A unary answer's body: at most one message, then the status trailers.
#[derive(Debug)]
pub struct Unary {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for Unary {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(
            self.trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
        )
    }
}

fn answer(result: Result<Vec<u8>, Status>) -> Response<Unary> {
    let mut trailers = HeaderMap::new();
    let data = match result {
        Ok(message) if message.len() > MAX_MESSAGE => {
            status_trailers(
                &mut trailers,
                Code::ResourceExhausted,
                "the answer is too large",
            );
            None
        }
        Ok(message) => {
            status_trailers(&mut trailers, Code::Ok, "");
            Some(frame(&message))
        }
        Err(status) => {
            status_trailers(&mut trailers, status.code, &status.message);
            None
        }
    };
    let mut response = Response::new(Unary {
        data,
        trailers: Some(trailers),
    });
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    response
}

fn status_trailers(trailers: &mut HeaderMap, code: Code, message: &str) {
    trailers.insert("grpc-status", HeaderValue::from(code as u16));
    if !message.is_empty()
        && let Ok(value) = HeaderValue::from_str(&percent_encode(message))
    {
        trailers.insert("grpc-message", value);
    }
}

async fn handle<H: Handler>(
    handler: Arc<H>,
    service: &'static str,
    request: Request<Incoming>,
) -> Response<Unary> {
    let grpc = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.starts_with("application/grpc"));
    if request.method() != Method::POST || !grpc {
        let mut response = answer(Err(Status::new(Code::Unimplemented, "not a gRPC call")));
        *response.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        return response;
    }
    let path = request.uri().path().to_owned();
    let Some(method) = path
        .strip_prefix('/')
        .and_then(|path| path.strip_prefix(service))
        .and_then(|path| path.strip_prefix('/'))
    else {
        return answer(Err(Status::new(
            Code::Unimplemented,
            format!("no method {path}"),
        )));
    };
    let method = method.to_owned();
    let body = match Limited::new(request.into_body(), MAX_MESSAGE + 5)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return answer(Err(Status::new(
                Code::ResourceExhausted,
                "the request is too large, or broke off",
            )));
        }
    };
    let message = match unframe(&body) {
        Ok(message) => message,
        Err(status) => return answer(Err(status)),
    };
    answer(handler.call(&method, message).await)
}

/// Serves `service`'s methods to every HTTP/2 connection on `listener` until `stop` changes, then
/// waits for calls in progress.
pub async fn serve<H: Handler>(
    listener: TcpListener,
    service: &'static str,
    handler: Arc<H>,
    mut stop: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let handler = handler.clone();
                let mut stop = stop.clone();
                connections.spawn(async move {
                    let connection = http2::Builder::new(TokioExecutor::new()).serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request| {
                            let handler = handler.clone();
                            async move { Ok::<_, Infallible>(handle(handler, service, request).await) }
                        }),
                    );
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = connection.as_mut() => {}
                        _ = stop.changed() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            }
            _ = stop.changed() => break,
        }
    }
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_round_trips_through_the_framing() {
        let framed = frame(b"hello");
        assert_eq!(&framed[..], b"\x00\x00\x00\x00\x05hello");
        assert_eq!(&unframe(&framed).unwrap()[..], b"hello");
    }

    #[test]
    fn anything_but_one_uncompressed_message_is_refused() {
        assert_eq!(
            unframe(b"\x00\x00").unwrap_err().code,
            Code::InvalidArgument
        );
        assert_eq!(
            unframe(b"\x01\x00\x00\x00\x01x").unwrap_err().code,
            Code::Unimplemented
        );
        let two = [frame(b"a"), frame(b"b")].concat();
        assert_eq!(unframe(&two).unwrap_err().code, Code::InvalidArgument);
    }

    #[test]
    fn status_messages_are_percent_encoded() {
        assert_eq!(percent_encode("50% off: ü"), "50%25 off: %C3%BC");
    }
}
