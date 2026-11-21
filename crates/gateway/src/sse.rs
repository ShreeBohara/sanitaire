//! Server-sent events, read incrementally from a server's stream and written back to the client
//! once the gateway has looked at each one.

/// The largest event the gateway relays, in bytes.
pub const MAX_EVENT: usize = 16 * 1024 * 1024;

/// One event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    /// Its `event:` type, if it had one.
    pub event: Option<String>,
    /// Its `data:` lines, joined with newlines.
    pub data: String,
    /// Its `id:`, if it had one.
    pub id: Option<String>,
    /// Its `retry:`, if it had one.
    pub retry: Option<String>,
}

impl Event {
    /// The event in wire form, ending with the blank line that dispatches it.
    #[must_use]
    pub fn to_wire(&self) -> String {
        let mut out = String::new();
        if let Some(id) = &self.id {
            out.push_str(&format!("id: {id}\n"));
        }
        if let Some(event) = &self.event {
            out.push_str(&format!("event: {event}\n"));
        }
        if let Some(retry) = &self.retry {
            out.push_str(&format!("retry: {retry}\n"));
        }
        for line in self.data.split('\n') {
            out.push_str(&format!("data: {line}\n"));
        }
        out.push('\n');
        out
    }
}

/// Reads events from chunks of a stream (the SSE parsing rules of the HTML standard).
#[derive(Debug, Default)]
pub struct Parser {
    line: Vec<u8>,
    after_cr: bool,
    current: Event,
    has_data: bool,
    size: usize,
}

impl Parser {
    /// Feeds a chunk and returns the events it completed.
    ///
    /// # Errors
    /// Fails if an event grows past [`MAX_EVENT`] or a line is not UTF-8.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Event>, String> {
        let mut events = Vec::new();
        for &byte in chunk {
            if self.after_cr {
                self.after_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\n' => self.end_line(&mut events)?,
                b'\r' => {
                    self.after_cr = true;
                    self.end_line(&mut events)?;
                }
                _ => {
                    self.line.push(byte);
                    self.size += 1;
                    if self.size > MAX_EVENT {
                        return Err("an event from the server is too large".to_owned());
                    }
                }
            }
        }
        Ok(events)
    }

    fn end_line(&mut self, events: &mut Vec<Event>) -> Result<(), String> {
        let line = String::from_utf8(std::mem::take(&mut self.line))
            .map_err(|_| "an event from the server is not UTF-8".to_owned())?;
        if line.is_empty() {
            if self.has_data {
                let mut event = std::mem::take(&mut self.current);
                if event.data.ends_with('\n') {
                    event.data.pop();
                }
                events.push(event);
            } else {
                self.current = Event::default();
            }
            self.has_data = false;
            self.size = 0;
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line.as_str(), ""),
        };
        match field {
            "data" => {
                self.current.data.push_str(value);
                self.current.data.push('\n');
                self.has_data = true;
            }
            "event" => self.current.event = Some(value.to_owned()),
            "id" if !value.contains('\0') => self.current.id = Some(value.to_owned()),
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                self.current.retry = Some(value.to_owned());
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn events_split_across_chunks_and_line_endings_parse() {
        let mut parser = Parser::default();
        let mut events = parser
            .push(b"id: 1\r\nevent: message\r\ndata: {\"a\":")
            .unwrap();
        assert!(events.is_empty());
        events.extend(
            parser
                .push(b"1}\r\n\r\n: comment\n\ndata: x\ndata: y\n\n")
                .unwrap(),
        );
        assert_eq!(
            events,
            vec![
                Event {
                    event: Some("message".to_owned()),
                    data: "{\"a\":1}".to_owned(),
                    id: Some("1".to_owned()),
                    retry: None,
                },
                Event {
                    data: "x\ny".to_owned(),
                    ..Event::default()
                },
            ]
        );
        assert_eq!(events[1].to_wire(), "data: x\ndata: y\n\n");
        // A lone CR ends a line too, and an event without data is not dispatched.
        let mut parser = Parser::default();
        let events = parser.push(b"event: ping\r\rdata:z\r\r").unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "z");
        assert_eq!(events[0].event, None);
    }

    #[test]
    fn an_oversized_event_is_refused() {
        let mut parser = Parser::default();
        let big = vec![b'a'; MAX_EVENT + 1];
        assert!(parser.push(&big).is_err());
    }
}
