# `pwned-password-check`

This tool is a combination Rust binary and scripting layer I (@ErichDonGubler)
wrote to get clarity on what passwords of mine might be compromised. The most
important logic is the Rust binary called `pwned-password-check`, which accepts
line-delimited passwords via `stdin`, and prints the ones Have I Been Pwned's
[Pwned Passwords API].

[Pwned Passwords API]: https://haveibeenpwned.com/API/v3#PwnedPasswords

## Example usage: Bitwarden via Nushell

Download a JSON export of your Bitwarden vault (which gets stored at, say,
`~/Downloads/bitwarden_export_16660606060606.json`), and run the following
Nushell snippet:

```nu
open ~/Downloads/bitwarden_export_16660606060606.json
  | bitwarden logins-by-most-common-passwords
  | get password
  | have-i-been-pwned check-with-pwned-passwords
```

