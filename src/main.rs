use std::{collections::HashSet, io::BufRead as _};

use itertools::Itertools as _;
use lazy_format::make_lazy_format;
use patricia_tree::PatriciaMap;
use sha1::{Digest as _, Sha1};

/// Given passwords as lines to `stdin`, print which passwords match in the Pwned Passwords
/// database.
///
/// See <https://haveibeenpwned.com/API/v3#PwnedPasswords> for more details.
#[derive(Debug, clap::Parser)]
struct Cli {}

mod k_anonymity {
    pub(crate) const NUM_SHA_1_BYTES: usize = 20;
    pub(crate) const NUM_UPPER_NIBBLES: usize = 5;
    pub(crate) const NUM_UPPER_BYTES: usize = NUM_UPPER_NIBBLES / 2 + (NUM_UPPER_NIBBLES % 2);
    pub(crate) const NUM_LOWER_BYTES: usize =
        NUM_SHA_1_BYTES - NUM_UPPER_BYTES + (NUM_UPPER_NIBBLES % 2);
    pub(crate) const LOWER_BYTE_START_INDEX: usize = NUM_UPPER_NIBBLES / 2;
}

fn display_upper_hex<'a>(slice: &'a [u8]) -> impl std::fmt::Display + 'a {
    make_lazy_format!(|f| {
        for &byte in slice {
            write!(f, "{:02X}", byte).unwrap();
        }
        Ok(())
    })
}

#[tokio::main]
async fn main() {
    env_logger::init();
    let Cli {} = clap::Parser::parse();

    let client = reqwest::Client::new();

    let mut upper_digit_hashes = PatriciaMap::new();
    log::trace!("reading `stdin`…");
    let passwords = std::io::stdin()
        .lock()
        .lines()
        .map(Result::unwrap)
        .collect::<HashSet<_>>();
    log::trace!("building Patricia tree of hashes…");
    for password in passwords {
        let hash = Sha1::digest(&password);
        let upper_bytes = &hash[..k_anonymity::NUM_UPPER_BYTES];
        let lower_bytes = &hash[k_anonymity::LOWER_BYTE_START_INDEX..];
        let lower_bytes_map = if let Some(map) = upper_digit_hashes.get_mut(upper_bytes) {
            map
        } else {
            upper_digit_hashes.insert(upper_bytes, PatriciaMap::default());
            upper_digit_hashes.get_mut(upper_bytes).unwrap()
        };
        log::debug!(
            "{password:?}: {} {}",
            display_upper_hex(upper_bytes),
            display_upper_hex(lower_bytes)
        );
        lower_bytes_map.insert(lower_bytes, password);
    }

    let mut upper_bytes_hex_digits_buf = String::with_capacity(k_anonymity::NUM_UPPER_BYTES);
    let mut lower_bytes_buf = Vec::with_capacity(k_anonymity::NUM_LOWER_BYTES);
    // TODO: Run more connections concurrently.
    for (upper_bytes, passwords_by_lower_bytes) in upper_digit_hashes.iter() {
        let upper_digits_hex = {
            upper_bytes_hex_digits_buf.clear();
            use std::fmt::Write as _;
            write!(
                &mut upper_bytes_hex_digits_buf,
                "{}",
                display_upper_hex(&upper_bytes)
            )
            .unwrap();
            &upper_bytes_hex_digits_buf[..k_anonymity::NUM_UPPER_NIBBLES]
        };
        let url = format!("https://api.pwnedpasswords.com/range/{upper_digits_hex}");
        let request = client.get(url);
        let response = request.send().await.unwrap().text().await.unwrap();

        for lower_bytes_entry in response.lines() {
            let (lower_bytes_hex, count) = lower_bytes_entry
                .split_at(k_anonymity::NUM_SHA_1_BYTES * 2 - k_anonymity::NUM_UPPER_NIBBLES);
            let _count = count.strip_prefix(':').unwrap();
            let lower_bytes = {
                lower_bytes_buf.clear();
                let mut parsed_nibbles = (0..lower_bytes_hex.len())
                    .map(|i| &lower_bytes_hex[i..i + 1])
                    .map(|b| u8::from_str_radix(b, 16).unwrap());
                if k_anonymity::LOWER_BYTE_START_INDEX < k_anonymity::NUM_UPPER_BYTES {
                    let byte_straddling_upper_and_lower = *upper_bytes.last().unwrap();
                    lower_bytes_buf.push(
                        (byte_straddling_upper_and_lower & 0xF0) | parsed_nibbles.next().unwrap(),
                    );
                };
                let parsed_bytes = parsed_nibbles.chunks(2);
                let parsed_bytes = parsed_bytes
                    .into_iter()
                    .map(|mut ch| ch.next().unwrap() << 4 | ch.next().unwrap());
                for hex_byte in parsed_bytes {
                    lower_bytes_buf.push(hex_byte);
                }
                &lower_bytes_buf
            };
            if let Some(pw) = passwords_by_lower_bytes.get(lower_bytes) {
                println!("{pw}");
            }
        }
    }
}
