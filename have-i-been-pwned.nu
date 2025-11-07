export def "check-with-pwned-passwords" --wrapped [
  ...args
]: list<string> -> list<string> {
  const CARGO_MANIFEST_PATH = path self './Cargo.toml'
  $in
    | str join "\n"
    | cargo run --manifest-path $CARGO_MANIFEST_PATH --quiet -- ...$args
    | lines
}
