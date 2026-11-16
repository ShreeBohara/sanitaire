use std::io::Read;

fn main() {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .expect("reading standard input");
    let counts = wc_lite::count(&text);
    println!("{} {} {}", counts.lines, counts.words, counts.bytes);
}
