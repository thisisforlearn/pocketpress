// pocketpress: a hyper-lightweight newspaper-style blog.
// Single static binary: std TcpListener + thread per connection + rusqlite (bundled).
// No web framework; HTTP, crypto, markdown-lite and multipart are hand-rolled below.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

const STYLE_CSS: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/app.js");

const SESSION_COOKIE: &str = "session";
const ANON_COOKIE: &str = "anon";
const SESSION_MAX_AGE: i64 = 30 * 24 * 60 * 60;
const PBKDF2_ITERS: u32 = 60_000;

// ---------------------------------------------------------------------------
// SHA-256 (hand-rolled), HMAC, PBKDF2-HMAC-SHA256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    // Padding: append 0x80, zeros, then 64-bit big-endian bit length.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    for b in block.iter() {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    for b in block.iter() {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut block_index: u32 = 1;
    while out.len() < out_len {
        let mut first = Vec::with_capacity(salt.len() + 4);
        first.extend_from_slice(salt);
        first.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &first);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block_index += 1;
    }
    out.truncate(out_len);
    out
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Random bytes: /dev/urandom on unix, time/pid/address mixing elsewhere.
// ---------------------------------------------------------------------------

static RAND_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn rand_bytes_system(n: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").ok()?;
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

#[cfg(not(unix))]
fn rand_bytes_system(_n: usize) -> Option<Vec<u8>> {
    None
}

fn rand_bytes_fallback(n: usize) -> Vec<u8> {
    // Fallback entropy mixing (Windows): time, pid, a stack address, a counter.
    let counter = RAND_COUNTER.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() ^ (d.subsec_nanos() as u64)) as u64)
        .unwrap_or(0x1234_5678_9abc_def0);
    let marker: u8 = 0xab;
    let addr = &marker as *const u8 as u64;
    let mut state = nanos
        ^ ((std::process::id() as u64) << 32)
        ^ addr.rotate_left(17)
        ^ counter;
    if state == 0 {
        state = 0x2545_f491_4f6c_dd1d;
    }
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let v = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        // Re-mix time occasionally so consecutive outputs diverge.
        state ^= SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0)
            .rotate_left(23);
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.truncate(n);
    out
}

fn rand_bytes(n: usize) -> Vec<u8> {
    match rand_bytes_system(n) {
        Some(b) => b,
        None => rand_bytes_fallback(n),
    }
}

fn random_hex(n_bytes: usize) -> String {
    hex_encode(&rand_bytes(n_bytes))
}

// ---------------------------------------------------------------------------
// Time / civil dates (no chrono)
// ---------------------------------------------------------------------------

fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days algorithm.
    let z = z_in + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1,12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn date_parts(ts: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, (secs / 3600) as u32, ((secs % 3600) / 60) as u32, (secs % 60) as u32)
}

const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
];
const MONTHS_SHORT: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn format_date(ts: i64) -> String {
    let (y, m, d, _, _, _) = date_parts(ts);
    let month = MONTHS.get((m.saturating_sub(1)) as usize).copied().unwrap_or("");
    format!("{:02} {} {}", d, month, y)
}

fn format_iso_date(ts: i64) -> String {
    let (y, m, d, _, _, _) = date_parts(ts);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

fn format_rfc822(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let (_, m, d, hh, mm, ss) = date_parts(ts);
    let (y, _, _) = civil_from_days(days);
    let weekday = (days + 4).rem_euclid(7) as usize; // 1970-01-01 was Thursday
    let wd = WEEKDAYS_SHORT.get(weekday).copied().unwrap_or("Sun");
    let month = MONTHS_SHORT.get((m.saturating_sub(1)) as usize).copied().unwrap_or("Jan");
    format!("{}, {:02} {} {} {:02}:{:02}:{:02} GMT", wd, d, month, y, hh, mm, ss)
}

// ---------------------------------------------------------------------------
// Escaping / URL helpers
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_path_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn parse_pairs(data: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in data.split('&') {
        if part.is_empty() {
            continue;
        }
        match part.split_once('=') {
            Some((k, v)) => out.push((
                percent_decode(k, true),
                percent_decode(v, true),
            )),
            None => out.push((percent_decode(part, true), String::new())),
        }
    }
    out
}

fn first_value(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

// ---------------------------------------------------------------------------
// Markdown-lite: escape everything, then a small safe subset. No raw HTML.
// ---------------------------------------------------------------------------

fn valid_link_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.contains(char::is_whitespace) || u.contains('"') || u.contains('\'')
        || u.contains('<') || u.contains('>')
    {
        return false;
    }
    if u.starts_with("//") {
        return false;
    }
    u.starts_with("http://")
        || u.starts_with("https://")
        || u.starts_with("mailto:")
        || u.starts_with('/')
        || u.starts_with('#')
}

fn find_subslice(haystack: &[char], needle: &[char], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut i = from;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn chars_slice(chars: &[char]) -> String {
    chars.iter().collect()
}

fn render_inline(input: &str, allow_images: bool) -> String {
    let chars: Vec<char> = input.chars().collect();
    render_inline_chars(&chars, allow_images)
}

fn render_inline_chars(chars: &[char], allow_images: bool) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        // `code`
        if c == '`' {
            if let Some(end) = find_subslice(chars, &['`'], i + 1) {
                out.push_str("<code>");
                out.push_str(&esc(&chars_slice(&chars[i + 1..end])));
                out.push_str("</code>");
                i = end + 1;
                continue;
            }
        }
        // ![alt](url)
        if allow_images && c == '!' && i + 1 < chars.len() && chars[i + 1] == '[' {
            if let Some(end) = parse_link_like(chars, i + 2) {
                let (text_end, url_start, url_end, total_end) = end;
                let alt = chars_slice(&chars[i + 2..text_end]);
                let url = chars_slice(&chars[url_start..url_end]).trim().to_string();
                if valid_link_url(&url) {
                    out.push_str(&format!(
                        "<img src=\"{}\" alt=\"{}\">",
                        esc(&url),
                        esc(&alt)
                    ));
                } else {
                    out.push_str(&esc(&alt));
                }
                i = total_end;
                continue;
            }
        }
        // [text](url)
        if c == '[' {
            if let Some((text_end, url_start, url_end, total_end)) = parse_link_like(chars, i + 1) {
                let text = chars_slice(&chars[i + 1..text_end]);
                let url = chars_slice(&chars[url_start..url_end]).trim().to_string();
                if valid_link_url(&url) {
                    out.push_str(&format!(
                        "<a href=\"{}\">{}</a>",
                        esc(&url),
                        render_inline_chars(&chars[i + 1..text_end], false)
                    ));
                } else {
                    out.push_str(&render_inline_chars(&chars[i + 1..text_end], false));
                }
                let _ = text;
                i = total_end;
                continue;
            }
        }
        // **bold**
        if c == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
            if let Some(end) = find_subslice(chars, &['*', '*'], i + 2) {
                if end > i + 2 {
                    out.push_str("<strong>");
                    out.push_str(&render_inline_chars(&chars[i + 2..end], allow_images));
                    out.push_str("</strong>");
                    i = end + 2;
                    continue;
                }
            }
        }
        // *italic*
        if c == '*' {
            if let Some(end) = find_subslice(chars, &['*'], i + 1) {
                if end > i + 1 {
                    out.push_str("<em>");
                    out.push_str(&render_inline_chars(&chars[i + 1..end], allow_images));
                    out.push_str("</em>");
                    i = end + 1;
                    continue;
                }
            }
        }
        // Plain character, escaped.
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// Parse `text](url)` starting just after '['. Returns
/// (text_end index of ']', url_start, url_end index of ')', index after ')').
fn parse_link_like(chars: &[char], start: usize) -> Option<(usize, usize, usize, usize)> {
    let bracket = find_subslice(chars, &[']', '('], start)?;
    let paren = bracket + 1;
    let end = find_subslice(chars, &[')'], paren + 1)?;
    Some((bracket, paren + 1, end, end + 1))
}

fn heading_level(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    let mut level = 0usize;
    for c in trimmed.chars() {
        if c == '#' {
            level += 1;
        } else {
            break;
        }
    }
    if level == 0 || level > 3 {
        return None;
    }
    let rest = &trimmed[level..];
    if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
        Some((level, rest.trim()))
    } else {
        None
    }
}

fn is_hr(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 3
        && (t.chars().all(|c| c == '-')
            || t.chars().all(|c| c == '*')
            || t.chars().all(|c| c == '_'))
}

fn is_block_start(line: &str) -> bool {
    let t = line.trim_start();
    heading_level(line).is_some()
        || is_hr(line)
        || t.starts_with("```")
        || t.starts_with('>')
        || t.starts_with("- ")
        || t == "-"
}

fn md_blocks(input: &str, allow_images: bool) -> Vec<String> {
    let lines: Vec<&str> = input.lines().collect();
    let mut blocks: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        // Fenced code block
        if trimmed.starts_with("```") {
            i += 1;
            let mut code_lines: Vec<&str> = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1; // closing fence
            }
            blocks.push(format!(
                "<pre><code>{}</code></pre>",
                esc(&code_lines.join("\n"))
            ));
            continue;
        }
        // Headings
        if let Some((level, text)) = heading_level(line) {
            blocks.push(format!(
                "<h{0}>{1}</h{0}>",
                level,
                render_inline(text, allow_images)
            ));
            i += 1;
            continue;
        }
        // Horizontal rule
        if is_hr(line) {
            blocks.push("<hr>".to_string());
            i += 1;
            continue;
        }
        // Blockquote (consecutive > lines)
        if trimmed.starts_with('>') {
            let mut parts: Vec<&str> = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim_start();
                if let Some(rest) = l.strip_prefix('>') {
                    parts.push(rest.trim());
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(format!(
                "<blockquote><p>{}</p></blockquote>",
                render_inline(&parts.join(" "), allow_images)
            ));
            continue;
        }
        // List (consecutive "- " lines)
        let lt = line.trim_start();
        if lt.starts_with("- ") || lt == "-" {
            let mut items: Vec<String> = Vec::new();
            while i < lines.len() {
                let l = lines[i].trim_start();
                if let Some(rest) = l.strip_prefix("- ") {
                    items.push(format!("<li>{}</li>", render_inline(rest.trim(), allow_images)));
                    i += 1;
                } else if l == "-" {
                    items.push("<li></li>".to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(format!("<ul>{}</ul>", items.join("\n")));
            continue;
        }
        // Paragraph: consecutive plain lines
        let mut parts: Vec<&str> = Vec::new();
        while i < lines.len() {
            let l = lines[i];
            if l.trim().is_empty() {
                break;
            }
            if !parts.is_empty() && is_block_start(l) {
                break;
            }
            parts.push(l.trim());
            i += 1;
        }
        if !parts.is_empty() {
            blocks.push(format!(
                "<p>{}</p>",
                render_inline(&parts.join(" "), allow_images)
            ));
        } else {
            i += 1;
        }
    }
    blocks
}

fn render_md(input: &str, allow_images: bool) -> String {
    md_blocks(input, allow_images).join("\n")
}

/// Plain text stripped of markdown, for excerpts / RSS descriptions.
fn plain_text(input: &str) -> String {
    let mut lines_out: Vec<String> = Vec::new();
    for line in input.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            continue;
        }
        if is_hr(line) {
            continue;
        }
        let mut s = t.to_string();
        if let Some((_, rest)) = heading_level(line) {
            s = rest.to_string();
        } else if let Some(rest) = s.strip_prefix('>') {
            s = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("- ") {
            s = rest.trim().to_string();
        }
        lines_out.push(strip_inline(&s));
    }
    lines_out
        .join(" ")
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
}

fn strip_inline(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '!' && i + 1 < chars.len() && chars[i + 1] == '[' {
            if let Some((text_end, _, _, total_end)) = parse_link_like(&chars, i + 2) {
                out.push_str(&chars_slice(&chars[i + 2..text_end]));
                i = total_end;
                continue;
            }
        }
        if c == '[' {
            if let Some((text_end, _, _, total_end)) = parse_link_like(&chars, i + 1) {
                out.push_str(&strip_inline(&chars_slice(&chars[i + 1..text_end])));
                i = total_end;
                continue;
            }
        }
        if c == '*' || c == '`' {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn excerpt(input: &str, max_chars: usize) -> String {
    let plain = plain_text(input);
    // First sentence-ish: cut at first sentence end within a generous window.
    let window: String = plain.chars().take(240).collect();
    for (idx, ch) in window.char_indices() {
        if (ch == '.' || ch == '!' || ch == '?')
            && window[idx..].starts_with(&['.', ' '][..])
        {
            return window[..idx + 1].to_string();
        }
    }
    if plain.chars().count() <= max_chars {
        plain
    } else {
        plain.chars().take(max_chars).collect()
    }
}

fn reading_minutes(body_md: &str) -> u32 {
    let words = plain_text(body_md).split_whitespace().count() as u32;
    ((words + 199) / 200).max(1)
}

// ---------------------------------------------------------------------------
// Small domain helpers
// ---------------------------------------------------------------------------

fn slugify(input: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true; // suppress leading dash
    for c in input.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "post".to_string()
    } else {
        out
    }
}

fn sanitize_tag(input: &str) -> String {
    let mut out = String::new();
    for c in input.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn parse_tags(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in input.split(',') {
        let tag = sanitize_tag(part.trim());
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

fn avatar_hue(name: &str) -> u32 {
    let mut h: u64 = 146_959_810_393_466_560_37;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(1_099_511_628_211);
    }
    (h % 360) as u32
}

fn initials(name: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    if words.is_empty() {
        return "?".to_string();
    }
    if words.len() == 1 {
        let mut cs = words[0].chars();
        let first = cs.next().map(|c| c.to_ascii_uppercase()).unwrap_or('?');
        match cs.next() {
            Some(second) => format!("{}{}", first, second.to_ascii_uppercase()),
            None => first.to_string(),
        }
    } else {
        let a = words[0].chars().next().map(|c| c.to_ascii_uppercase()).unwrap_or('?');
        let b = words[1].chars().next().map(|c| c.to_ascii_uppercase()).unwrap_or('?');
        format!("{}{}", a, b)
    }
}

fn avatar_html(name: &str) -> String {
    format!(
        "<span class=\"avatar\" style=\"--hue:{}\" aria-hidden=\"true\">{}</span>",
        avatar_hue(name),
        esc(&initials(name))
    )
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(raw);
    let mut out = String::new();
    for c in base.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() || out == "." {
        "file".to_string()
    } else {
        out
    }
}

fn extension_of(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => String::new(),
    }
}

fn media_content_type(stored_name: &str) -> &'static str {
    match extension_of(stored_name).as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "pdf" => "application/pdf",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn is_allowed_media_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "mp4" | "webm" | "mp3" | "pdf" | "txt" | "md"
    )
}

fn format_size(n: i64) -> String {
    if n < 1024 {
        format!("{} B", n)
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

struct App {
    db_path: PathBuf,
    uploads: PathBuf,
    max_upload_bytes: u64,
}

// ---------------------------------------------------------------------------
// HTTP types
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct Request {
    method: String,
    path: String,
    segments: Vec<String>,
    query_pairs: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    cookies: HashMap<String, String>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn query(&self, key: &str) -> Option<String> {
        first_value(&self.query_pairs, key)
    }
    fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(|s| s.as_str())
    }
}

struct Response {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    extra_headers: Vec<(String, String)>,
}

impl Response {
    fn html(status: u16, body: String) -> Response {
        Response {
            status,
            content_type: "text/html; charset=utf-8".to_string(),
            body: body.into_bytes(),
            extra_headers: Vec::new(),
        }
    }
    fn text(status: u16, body: String, content_type: &str) -> Response {
        Response {
            status,
            content_type: content_type.to_string(),
            body: body.into_bytes(),
            extra_headers: Vec::new(),
        }
    }
    fn redirect(location: &str) -> Response {
        let mut r = Response::html(302, String::new());
        r.status = 302;
        r.extra_headers.push(("Location".to_string(), location.to_string()));
        r
    }
    fn redirect303(location: &str) -> Response {
        let mut r = Response::html(303, String::new());
        r.status = 303;
        r.extra_headers.push(("Location".to_string(), location.to_string()));
        r
    }
    fn with_header(mut self, name: &str, value: &str) -> Response {
        self.extra_headers.push((name.to_string(), value.to_string()));
        self
    }
    fn not_modified(etag: &str, content_type: &str) -> Response {
        Response::text(304, String::new(), content_type)
            .with_header("ETag", etag)
            .with_header("Cache-Control", "no-cache")
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        304 => "Not Modified",
        303 => "See Other",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn internal_error(e: &dyn std::fmt::Display) -> Response {
    eprintln!("internal error: {}", e);
    Response::html(
        500,
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>500</title></head><body><h1>Something went wrong</h1><p>Please try again later.</p></body></html>".to_string(),
    )
}

// Reading a request ----------------------------------------------------------

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() {
        return None;
    }
    let mut i = from;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn read_line_limited(reader: &mut impl BufRead, limit: usize) -> Option<String> {
    let mut buf = String::new();
    match reader.read_line(&mut buf) {
        Ok(0) => None,
        Ok(_) => {
            if buf.len() > limit {
                let truncated: String = buf.chars().take(limit).collect();
                Some(truncated)
            } else {
                Some(buf)
            }
        }
        Err(_) => None,
    }
}

/// Returns None on a clean empty connection.
fn read_request(reader: &mut BufReader<std::net::TcpStream>, max_body: u64) -> Option<Result<Request, Response>> {
    let first = read_line_limited(reader, 8192)?;
    let first_trimmed = first.trim_end().to_string();
    if first_trimmed.is_empty() {
        return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8")));
    }
    let mut parts = first_trimmed.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8")));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let line = match read_line_limited(reader, 8192) {
            Some(l) => l,
            None => break,
        };
        let t = line.trim_end().to_string();
        if t.is_empty() {
            break;
        }
        if headers.len() > 100 {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let header_get = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };

    // Body
    let mut body: Vec<u8> = Vec::new();
    let transfer_encoding = header_get("transfer-encoding").unwrap_or_default().to_ascii_lowercase();
    if transfer_encoding.contains("chunked") {
        loop {
            let size_line = match read_line_limited(reader, 1024) {
                Some(l) => l,
                None => return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8"))),
            };
            let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
            let size = match usize::from_str_radix(size_str, 16) {
                Ok(n) => n,
                Err(_) => return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8"))),
            };
            if size == 0 {
                // trailers until empty line
                loop {
                    match read_line_limited(reader, 8192) {
                        Some(l) if l.trim().is_empty() => break,
                        Some(_) => continue,
                        None => break,
                    }
                }
                break;
            }
            if body.len() as u64 + size as u64 > max_body {
                return Some(Err(Response::text(413, "Payload too large".to_string(), "text/plain; charset=utf-8")));
            }
            let mut chunk = vec![0u8; size];
            if reader.read_exact(&mut chunk).is_err() {
                return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8")));
            }
            body.extend_from_slice(&chunk);
            // trailing CRLF
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(cl) = header_get("content-length") {
        let n: u64 = cl.trim().parse().unwrap_or(0);
        if n > max_body {
            return Some(Err(Response::text(413, "Payload too large".to_string(), "text/plain; charset=utf-8")));
        }
        body = vec![0u8; n as usize];
        if n > 0 && reader.read_exact(&mut body).is_err() {
            return Some(Err(Response::text(400, "Bad request".to_string(), "text/plain; charset=utf-8")));
        }
    }

    // Target -> path / query (tolerate absolute-form targets)
    let mut target_path = target.clone();
    if let Some(pos) = target_path.find("://") {
        let after = &target_path[pos + 3..];
        target_path = match after.find('/') {
            Some(slash) => format!("/{}", &after[slash + 1..]),
            None => "/".to_string(),
        };
    }
    let (raw_path, query_string) = match target_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target_path.clone(), String::new()),
    };
    let segments: Vec<String> = raw_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s, false))
        .collect();
    let query_pairs = parse_pairs(&query_string);

    let mut cookies: HashMap<String, String> = HashMap::new();
    if let Some(cookie_header) = header_get("cookie") {
        for part in cookie_header.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                cookies.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }

    Some(Ok(Request {
        method,
        path: raw_path,
        segments,
        query_pairs,
        headers,
        body,
        cookies,
    }))
}

fn write_response(stream: &mut std::net::TcpStream, resp: &Response, is_head: bool) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        resp.status,
        status_reason(resp.status)
    );
    let has = |name: &str, extra: &[(String, String)]| {
        extra.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    if !has("content-type", &resp.extra_headers) {
        head.push_str(&format!("Content-Type: {}\r\n", resp.content_type));
    }
    for (k, v) in &resp.extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("Referrer-Policy: same-origin\r\n");
    head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !is_head {
        let _ = stream.write_all(&resp.body);
    }
    let _ = stream.flush();
}

// Form parsing ---------------------------------------------------------------

#[allow(dead_code)]
struct UploadedFile {
    field: String,
    filename: String,
    content_type: String,
    data: Vec<u8>,
}

struct FormData {
    fields: HashMap<String, String>,
    files: Vec<UploadedFile>,
}

impl FormData {
    fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|s| s.as_str())
    }
}

fn parse_urlencoded(body: &[u8]) -> FormData {
    let text = String::from_utf8_lossy(body);
    let mut fields = HashMap::new();
    for (k, v) in parse_pairs(&text) {
        fields.entry(k).or_insert(v);
    }
    FormData { fields, files: Vec::new() }
}

fn parse_multipart(body: &[u8], content_type: &str) -> Option<FormData> {
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim().trim_matches('"'))?;
    if boundary.is_empty() {
        return None;
    }
    let delimiter = format!("--{}", boundary).into_bytes();
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut files: Vec<UploadedFile> = Vec::new();

    let mut positions: Vec<usize> = Vec::new();
    let mut from = 0usize;
    while let Some(pos) = find_bytes(body, &delimiter, from) {
        positions.push(pos);
        from = pos + delimiter.len();
    }
    for w in 0..positions.len() {
        let start = positions[w] + delimiter.len();
        let end = if w + 1 < positions.len() {
            positions[w + 1]
        } else {
            body.len()
        };
        if start >= end {
            continue;
        }
        let mut segment = &body[start..end];
        // Closing delimiter "--" right after boundary: end of parts.
        if segment.starts_with(b"--") {
            break;
        }
        if segment.starts_with(b"\r\n") {
            segment = &segment[2..];
        } else if segment.starts_with(b"\n") {
            segment = &segment[1..];
        }
        // Strip the CRLF that precedes the next delimiter.
        if segment.ends_with(b"\r\n") {
            segment = &segment[..segment.len() - 2];
        } else if segment.ends_with(b"\n") {
            segment = &segment[..segment.len() - 1];
        }
        let header_end = match find_bytes(segment, b"\r\n\r\n", 0) {
            Some(p) => p,
            None => match find_bytes(segment, b"\n\n", 0) {
                Some(p) => p,
                None => continue,
            },
        };
        let skip = if segment[header_end] == b'\r' { 4 } else { 2 };
        let part_headers = String::from_utf8_lossy(&segment[..header_end]).to_lowercase();
        let data = &segment[header_end + skip..];

        let name = disposition_param(&part_headers, "name=");
        let filename = disposition_param(&part_headers, "filename=");
        let ctype = part_headers
            .lines()
            .find(|l| l.starts_with("content-type:"))
            .map(|l| l["content-type:".len()..].trim().to_string())
            .unwrap_or_default();

        match (name, filename) {
            (Some(n), Some(fname)) => {
                if !fname.is_empty() {
                    files.push(UploadedFile {
                        field: n,
                        filename: fname,
                        content_type: ctype,
                        data: data.to_vec(),
                    });
                }
            }
            (Some(n), None) => {
                fields.insert(n, String::from_utf8_lossy(data).into_owned());
            }
            _ => {}
        }
    }
    Some(FormData { fields, files })
}

fn disposition_param(headers_lower: &str, param: &str) -> Option<String> {
    let idx = headers_lower.find(param)?;
    let rest = &headers_lower[idx + param.len()..];
    let rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        // NOTE: headers were lowercased for lookup; filenames are then
        // sanitized anyway, and case is restored from the raw segment by
        // the caller path where it matters (sanitize + extension lower).
        Some(stripped[..end].to_string())
    } else {
        let end = rest.find(|c| c == ';' || c == '\r' || c == '\n').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

fn parse_form(req: &Request) -> FormData {
    let ct = req.header("content-type").unwrap_or("").to_ascii_lowercase();
    if ct.contains("multipart/form-data") {
        if let Some(form) = parse_multipart(&req.body, req.header("content-type").unwrap_or("")) {
            return form;
        }
        return FormData { fields: HashMap::new(), files: Vec::new() };
    }
    // Default: urlencoded (also works for a bare query-style body).
    parse_urlencoded(&req.body)
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

#[derive(Clone)]
#[allow(dead_code)]
struct User {
    id: i64,
    name: String,
    email: String,
    role: String,
}

#[allow(dead_code)]
struct Post {
    id: i64,
    slug: String,
    title: String,
    body_md: String,
    status: String,
    author_id: i64,
    author_name: String,
    created_at: i64,
    updated_at: i64,
}

#[allow(dead_code)]
struct Comment {
    id: i64,
    post_id: i64,
    user_id: Option<i64>,
    name: String,
    body: String,
    created_at: i64,
    role: String,
}

#[allow(dead_code)]
struct MediaRow {
    id: i64,
    filename: String,
    stored_name: String,
    content_type: String,
    size: i64,
    created_at: i64,
}

fn open_db(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA cache_size=-2000;
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=ON;
         PRAGMA busy_timeout=5000;",
    )?;
    Ok(conn)
}

fn init_db(app: &App) -> Result<(), rusqlite::Error> {
    let conn = open_db(&app.db_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            pass_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','reader')),
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            body_md TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL CHECK(status IN ('draft','published')),
            author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS post_tags(
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            tag TEXT NOT NULL,
            PRIMARY KEY(post_id, tag)
        );
        CREATE TABLE IF NOT EXISTS comments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            name TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS media(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            content_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_posts_status ON posts(status, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at ASC);",
    )?;
    let defaults: [(&str, &str); 8] = [
        ("site_title", "vaibhav"),
        ("tagline", "a newspaper written from a phone"),
        (
            "about",
            "# About\n\nvaibhav is a small newspaper written from a phone, \
             served from Termux. Short notes, longer stories, and everything \
             in between — set in one file and read anywhere.",
        ),
        ("github", ""),
        ("gitlab", ""),
        ("huggingface", ""),
        ("email", ""),
        ("samples_seeded", ""),
    ];
    for (k, v) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES(?1, ?2)",
            params![k, v],
        )?;
    }
    // Seed sample posts if an admin already exists and we have not seeded yet.
    let seeded = get_setting(&conn, "samples_seeded").unwrap_or_default();
    if seeded != "1" {
        if let Ok(Some(admin)) = first_admin(&conn) {
            seed_sample_posts(&conn, admin.id)?;
            conn.execute(
                "UPDATE settings SET value='1' WHERE key='samples_seeded'",
                [],
            )?;
        }
    }
    Ok(())
}

fn get_setting(conn: &Connection, key: &str) -> Result<String, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT value FROM settings WHERE key=?1")?;
    let mut rows = stmt.query(params![key])?;
    match rows.next()? {
        Some(row) => row.get(0),
        None => Ok(String::new()),
    }
}

fn get_settings(conn: &Connection) -> Result<HashMap<String, String>, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    let mut rows = stmt.query([])?;
    let mut map = HashMap::new();
    while let Some(row) = rows.next()? {
        let k: String = row.get(0)?;
        let v: String = row.get(1)?;
        map.insert(k, v);
    }
    Ok(map)
}

fn setting<'a>(settings: &'a HashMap<String, String>, key: &str, default: &'a str) -> &'a str {
    match settings.get(key) {
        Some(v) if !v.is_empty() => v.as_str(),
        _ => default,
    }
}

fn count_where(conn: &Connection, sql: &str) -> i64 {
    match conn.query_row(sql, [], |row| row.get::<_, i64>(0)) {
        Ok(n) => n,
        Err(_) => 0,
    }
}

fn make_password(password: &str) -> (String, String) {
    let salt = rand_bytes(16);
    let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERS, 32);
    (hex_encode(&hash), hex_encode(&salt))
}

fn verify_password(password: &str, pass_hash_hex: &str, salt_hex: &str) -> bool {
    let salt = match hex_decode(salt_hex) {
        Some(s) => s,
        None => return false,
    };
    let expected = match hex_decode(pass_hash_hex) {
        Some(h) => h,
        None => return false,
    };
    let computed = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERS, expected.len());
    constant_time_eq(&computed, &expected)
}

fn first_admin(conn: &Connection) -> Result<Option<User>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, name, email, role FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1",
    )?;
    let mut rows = stmt.query([])?;
    match rows.next()? {
        Some(row) => Ok(Some(User {
            id: row.get(0)?,
            name: row.get(1)?,
            email: row.get(2)?,
            role: row.get(3)?,
        })),
        None => Ok(None),
    }
}

fn create_session(conn: &Connection, user_id: i64) -> Result<String, rusqlite::Error> {
    let token = random_hex(32); // 32 random bytes, hex
    let token_hash = sha256_hex(token.as_bytes());
    let expires = now_unix() + SESSION_MAX_AGE;
    conn.execute(
        "INSERT INTO sessions(token_hash, user_id, expires_at) VALUES(?1, ?2, ?3)",
        params![token_hash, user_id, expires],
    )?;
    Ok(token)
}

fn session_cookie_header(token: &str) -> String {
    format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        SESSION_COOKIE, token, SESSION_MAX_AGE
    )
}

fn clear_session_cookie_header() -> String {
    format!("{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0", SESSION_COOKIE)
}

fn anon_cookie_header(value: &str) -> String {
    format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        ANON_COOKIE, value, SESSION_MAX_AGE
    )
}

/// Per-session (or per-anon-cookie) CSRF token: sha256(token) hex, truncated.
fn csrf_token_for(secret: &str) -> String {
    let h = sha256_hex(secret.as_bytes());
    h.chars().take(32).collect()
}

fn current_user(
    conn: &Connection,
    session_token: Option<&str>,
) -> Result<Option<User>, rusqlite::Error> {
    let token = match session_token {
        Some(t) if !t.is_empty() => t,
        _ => return Ok(None),
    };
    let token_hash = sha256_hex(token.as_bytes());
    let now = now_unix();
    let _ = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now]);
    let mut stmt = conn.prepare(
        "SELECT u.id, u.name, u.email, u.role FROM sessions s \
         JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = ?1 AND s.expires_at > ?2",
    )?;
    let mut rows = stmt.query(params![token_hash, now])?;
    match rows.next()? {
        Some(row) => Ok(Some(User {
            id: row.get(0)?,
            name: row.get(1)?,
            email: row.get(2)?,
            role: row.get(3)?,
        })),
        None => Ok(None),
    }
}

fn unique_slug(conn: &Connection, base: &str, exclude_post_id: Option<i64>) -> Result<String, rusqlite::Error> {
    let mut candidate = base.to_string();
    let mut n = 2u32;
    loop {
        let exists: bool = match exclude_post_id {
            Some(id) => {
                let c: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM posts WHERE slug=?1 AND id<>?2",
                    params![candidate, id],
                    |r| r.get(0),
                )?;
                c > 0
            }
            None => {
                let c: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM posts WHERE slug=?1",
                    params![candidate],
                    |r| r.get(0),
                )?;
                c > 0
            }
        };
        if !exists {
            return Ok(candidate);
        }
        candidate = format!("{}-{}", base, n);
        n += 1;
    }
}

const POST_SELECT: &str = "SELECT p.id, p.slug, p.title, p.body_md, p.status, p.author_id, \
    COALESCE(u.name,''), p.created_at, p.updated_at \
    FROM posts p LEFT JOIN users u ON u.id = p.author_id";

fn row_to_post(row: &rusqlite::Row) -> Result<Post, rusqlite::Error> {
    Ok(Post {
        id: row.get(0)?,
        slug: row.get(1)?,
        title: row.get(2)?,
        body_md: row.get(3)?,
        status: row.get(4)?,
        author_id: row.get(5)?,
        author_name: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn published_posts(conn: &Connection) -> Result<Vec<Post>, rusqlite::Error> {
    let sql = format!(
        "{} WHERE p.status='published' ORDER BY p.created_at DESC, p.id DESC",
        POST_SELECT
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row_to_post(row)?);
    }
    Ok(out)
}

fn all_posts(conn: &Connection) -> Result<Vec<Post>, rusqlite::Error> {
    let sql = format!("{} ORDER BY p.updated_at DESC, p.id DESC", POST_SELECT);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row_to_post(row)?);
    }
    Ok(out)
}

fn post_by_slug(conn: &Connection, slug: &str, published_only: bool) -> Result<Option<Post>, rusqlite::Error> {
    let sql = if published_only {
        format!("{} WHERE p.slug=?1 AND p.status='published'", POST_SELECT)
    } else {
        format!("{} WHERE p.slug=?1", POST_SELECT)
    };
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![slug])?;
    match rows.next()? {
        Some(row) => Ok(Some(row_to_post(row)?)),
        None => Ok(None),
    }
}

fn post_by_id(conn: &Connection, id: i64) -> Result<Option<Post>, rusqlite::Error> {
    let sql = format!("{} WHERE p.id=?1", POST_SELECT);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![id])?;
    match rows.next()? {
        Some(row) => Ok(Some(row_to_post(row)?)),
        None => Ok(None),
    }
}

fn tags_for_post(conn: &Connection, post_id: i64) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT tag FROM post_tags WHERE post_id=?1 ORDER BY tag ASC")?;
    let mut rows = stmt.query(params![post_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row.get(0)?);
    }
    Ok(out)
}

fn set_post_tags(conn: &Connection, post_id: i64, tags: &[String]) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM post_tags WHERE post_id=?1", params![post_id])?;
    for tag in tags {
        conn.execute(
            "INSERT OR IGNORE INTO post_tags(post_id, tag) VALUES(?1, ?2)",
            params![post_id, tag],
        )?;
    }
    Ok(())
}

fn tag_counts(conn: &Connection) -> Result<Vec<(String, i64)>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT pt.tag, COUNT(*) FROM post_tags pt \
         JOIN posts p ON p.id = pt.post_id WHERE p.status='published' \
         GROUP BY pt.tag ORDER BY COUNT(*) DESC, pt.tag ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push((row.get(0)?, row.get(1)?));
    }
    Ok(out)
}

fn comments_for_post(conn: &Connection, post_id: i64) -> Result<Vec<Comment>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT c.id, c.post_id, c.user_id, c.name, c.body, c.created_at, COALESCE(u.role,'') \
         FROM comments c LEFT JOIN users u ON u.id = c.user_id \
         WHERE c.post_id=?1 ORDER BY c.created_at ASC, c.id ASC",
    )?;
    let mut rows = stmt.query(params![post_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(Comment {
            id: row.get(0)?,
            post_id: row.get(1)?,
            user_id: row.get(2)?,
            name: row.get(3)?,
            body: row.get(4)?,
            created_at: row.get(5)?,
            role: row.get(6)?,
        });
    }
    Ok(out)
}

fn seed_sample_posts(conn: &Connection, author_id: i64) -> Result<(), rusqlite::Error> {
    let now = now_unix();
    let samples: [(&str, &str, &[&str], &str); 3] = [
        (
            "Writing from Termux",
            "termux",
            &["termux", "writing"],
            "# Writing from Termux\n\n\
             This whole newspaper runs from a phone. **Termux** gives a real \
             Linux environment in your pocket, and this blog is a single small \
             binary that serves it.\n\n\
             - No server rack\n- No database daemon\n- One file, one port\n\n\
             Everything is written, typeset and published without leaving the phone.\n\n\
             (sample post — delete me)",
        ),
        (
            "Sample: notes need margins",
            "sample-notes-need-margins",
            &["writing", "meta"],
            "## Notes need margins\n\n\
             Readers leave notes in the margin of a story. That is the whole \
             idea here: short, honest responses living next to the text.\n\n\
             > A newspaper is a conversation, set in type.\n\n\
             Try leaving a note below. Markdown-lite works: **bold**, *italic*, \
             `code` and [links](/about).\n\n\
             (sample post — delete me)",
        ),
        (
            "Sample: how this paper is made",
            "sample-how-this-paper-is-made",
            &["meta", "termux"],
            "## How this paper is made\n\n\
             One static binary, one SQLite file, and a handful of pages rendered \
             on the spot. Posts are written in **markdown-lite**, images live in \
             an `uploads/` folder, and the whole thing sits happily behind a \
             tunnel.\n\n\
             ```\n./pocketpress\n```\n\n\
             Edit or delete this post from the admin desk whenever you are ready.\n\n\
             (sample post — delete me)",
        ),
    ];
    for (title, slug_base, tags, body) in samples {
        let slug = unique_slug(conn, slug_base, None)?;
        conn.execute(
            "INSERT INTO posts(slug, title, body_md, status, author_id, created_at, updated_at) \
             VALUES(?1, ?2, ?3, 'published', ?4, ?5, ?5)",
            params![slug, title, body, author_id, now],
        )?;
        let post_id = conn.last_insert_rowid();
        for tag in tags {
            conn.execute(
                "INSERT OR IGNORE INTO post_tags(post_id, tag) VALUES(?1, ?2)",
                params![post_id, tag],
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Page layout (newspaper masthead / colophon) — class contract
// ---------------------------------------------------------------------------

fn social_links_html(settings: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut links: Vec<(String, String)> = Vec::new();
    let site_link = |key: &str, label: &str, links: &mut Vec<(String, String)>| {
        let v = settings.get(key).map(|s| s.trim()).unwrap_or("");
        if (v.starts_with("http://") || v.starts_with("https://")) && !v.contains('"') {
            links.push((label.to_string(), v.to_string()));
        }
    };
    site_link("github", "GitHub", &mut links);
    site_link("gitlab", "GitLab", &mut links);
    site_link("huggingface", "Hugging Face", &mut links);
    let email = settings.get("email").map(|s| s.trim()).unwrap_or("");
    if !email.is_empty() && !email.contains(char::is_whitespace) {
        let href = if email.starts_with("mailto:") {
            email.to_string()
        } else {
            format!("mailto:{}", email)
        };
        links.push(("Email".to_string(), href));
    }
    links
}

fn shell(
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
    title: &str,
    content: &str,
) -> String {
    let site_title = setting(settings, "site_title", "vaibhav");
    let tagline = setting(settings, "tagline", "a newspaper written from a phone");
    let today = format_date(now_unix());
    let page_title = if title.is_empty() {
        esc(site_title)
    } else {
        format!("{} — {}", esc(title), esc(site_title))
    };

    let mut nav_right = String::new();
    match user {
        Some(u) => {
            if u.role == "admin" {
                nav_right.push_str("<a href=\"/admin/new\">Write</a>");
                nav_right.push_str("<a href=\"/admin#settings\">Settings</a>");
                nav_right.push_str(&format!(
                    "<a class=\"nav-user\" href=\"/admin\">{}<span>{}</span></a>",
                    avatar_html(&u.name),
                    esc(&u.name)
                ));
            } else {
                nav_right.push_str(&format!(
                    "<span class=\"nav-user\">{}<span>{}</span></span>",
                    avatar_html(&u.name),
                    esc(&u.name)
                ));
            }
            let csrf = session_token.map(csrf_token_for).unwrap_or_default();
            nav_right.push_str(&format!(
                "<form method=\"post\" action=\"/logout\" class=\"nav-logout\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <button type=\"submit\" class=\"btn btn-quiet\">Logout</button></form>",
                esc(&csrf)
            ));
        }
        None => {
            nav_right.push_str("<a href=\"/login\">Sign in</a>");
            nav_right.push_str("<a href=\"/register\">Join</a>");
        }
    }

    let mut footer_links = String::new();
    for (label, href) in social_links_html(settings) {
        footer_links.push_str(&format!(
            "<a href=\"{}\">{}</a>",
            esc(&href),
            esc(&label)
        ));
    }
    footer_links.push_str("<a href=\"/rss.xml\">RSS</a>");
    footer_links.push_str("<a href=\"/\">Front page</a>");

    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n\
         <meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"#e9dcb8\">\n\
         <meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"#090d1a\">\n\
         <title>{}</title>\n<script>try{{var q=new URLSearchParams(location.search).get('theme');if(q==='dark'||q==='light'){{localStorage.setItem('pocketpress-theme',q);}}var s=localStorage.getItem('pocketpress-theme');if(s==='dark'||s==='light'){{document.documentElement.dataset.theme=s;}}}}catch(e){{}}</script><link rel=\"stylesheet\" href=\"/style.css\">\n\
         <script src=\"/app.js\" defer></script>\n</head>\n<body>\n\
         <a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
         <header class=\"masthead\">\
         <div class=\"masthead-top\"><span class=\"paper-date\">{}</span><span class=\"paper-edition\">written on android, served from termux</span></div>\
         <p class=\"paper-name\"><a href=\"/\">{}</a></p>\
         <p class=\"paper-tagline\">{}</p>\
         <nav class=\"paper-nav\">\
         <a href=\"/\">Front page</a><a href=\"/about\">About</a><a href=\"/rss.xml\">RSS</a>\
         <span class=\"nav-right\">{}</span>\
         <button type=\"button\" id=\"theme-toggle\" class=\"btn btn-quiet theme-toggle\" aria-pressed=\"false\">Dark mode</button>\
         <form class=\"nav-search\" method=\"get\" action=\"/search\">\
         <input type=\"search\" name=\"q\" placeholder=\"Search\" aria-label=\"Search\">\
         <button type=\"submit\" class=\"btn btn-quiet\">Search</button></form>\
         </nav></header>\n{}\n\
         <footer class=\"colophon\"><p class=\"colophon-name\">{}</p>\
         <div class=\"colophon-links\">{}</div>\
         <p class=\"colophon-line\">Set in one file, run from a phone, read anywhere. Built for Termux.</p></footer>\n\
         </body>\n</html>",
        page_title,
        esc(&today),
        esc(site_title),
        esc(tagline),
        nav_right,
        content,
        esc(site_title),
        footer_links
    )
}

fn page_404(settings: &HashMap<String, String>, user: Option<&User>, session_token: Option<&str>) -> Response {
    let content = "<main id=\"content\" tabindex=\"-1\" class=\"front\"><article class=\"lead-story\">\
        <h1 class=\"headline\">Nothing on this page</h1>\
        <p class=\"dek\">The story you are looking for is not in this edition.</p>\
        <p><a href=\"/\">Return to the front page</a></p></article></main>";
    Response::html(404, shell(settings, user, session_token, "Not found", content))
}

fn page_403(settings: &HashMap<String, String>, user: Option<&User>, session_token: Option<&str>) -> Response {
    let content = "<main id=\"content\" tabindex=\"-1\" class=\"front\"><article class=\"lead-story\">\
        <h1 class=\"headline\">Not permitted</h1>\
        <p class=\"dek\">That request was refused.</p>\
        <p><a href=\"/\">Return to the front page</a></p></article></main>";
    Response::html(403, shell(settings, user, session_token, "Forbidden", content))
}

fn byline_html(author_name: &str, ts: i64, minutes: Option<u32>) -> String {
    let mut s = format!(
        "{}<span class=\"byline-name\">{}</span>, <time datetime=\"{}\">{}</time>",
        avatar_html(author_name),
        esc(author_name),
        format_iso_date(ts),
        format_date(ts)
    );
    if let Some(m) = minutes {
        s.push_str(&format!(", {} min read", m));
    }
    format!("<p class=\"byline\">{}</p>", s)
}

fn tag_row_html(tags: &[String]) -> String {
    if tags.is_empty() {
        return String::new();
    }
    let mut s = String::from("<div class=\"tag-row\">");
    for tag in tags {
        s.push_str(&format!(
            "<a class=\"tag\" href=\"/tag/{}\">{}</a>",
            url_path_encode(tag),
            esc(tag)
        ));
    }
    s.push_str("</div>");
    s
}

fn index_row_html(post: &Post, tags: &[String]) -> String {
    format!(
        "<article class=\"index-row\"><h3 class=\"headline\"><a href=\"/post/{}\">{}</a></h3>\
         <p class=\"dek\">{}</p>{}{}</article>",
        url_path_encode(&post.slug),
        esc(&post.title),
        esc(&excerpt(&post.body_md, 180)),
        byline_html(&post.author_name, post.created_at, None),
        tag_row_html(tags)
    )
}

// CSRF helpers ---------------------------------------------------------------

fn submitted_csrf(req: &Request, form: &FormData) -> String {
    if let Some(v) = form.get("csrf") {
        return v.to_string();
    }
    req.header("x-csrf-token").unwrap_or("").to_string()
}

fn csrf_ok(req: &Request, form: &FormData, expected: &str) -> bool {
    !expected.is_empty() && constant_time_eq(submitted_csrf(req, form).as_bytes(), expected.as_bytes())
}

fn effective_anon(req: &Request) -> (String, Option<String>) {
    match req.cookie(ANON_COOKIE) {
        Some(v) if !v.is_empty() => (v.to_string(), None),
        _ => {
            let v = random_hex(32);
            let header = anon_cookie_header(&v);
            (v, Some(header))
        }
    }
}

fn csrf_for(user: Option<&User>, session_token: Option<&str>, anon: &str) -> String {
    match user {
        Some(_) => session_token.map(csrf_token_for).unwrap_or_default(),
        None => csrf_token_for(anon),
    }
}

fn hidden_csrf(token: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(token)
    )
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn front_page(
    conn: &Connection,
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
) -> Result<Response, rusqlite::Error> {
    let posts = published_posts(conn)?;
    let tags = tag_counts(conn)?;
    let notes_count = count_where(conn, "SELECT COUNT(*) FROM comments");

    let lead_html: String;
    if let Some(lead) = posts.first() {
        let lead_tags = tags_for_post(conn, lead.id)?;
        let blocks = md_blocks(&lead.body_md, true);
        let first_blocks: Vec<String> = blocks.into_iter().take(3).collect();
        lead_html = format!(
            "<article class=\"lead-story\"><h1 class=\"lead-headline\"><a href=\"/post/{}\">{}</a></h1>\
             <p class=\"dek\">{}</p>{}<div class=\"lead-body\">{}</div>{}</article>",
            url_path_encode(&lead.slug),
            esc(&lead.title),
            esc(&excerpt(&lead.body_md, 220)),
            byline_html(&lead.author_name, lead.created_at, Some(reading_minutes(&lead.body_md))),
            first_blocks.join("\n"),
            tag_row_html(&lead_tags)
        );
    } else {
        lead_html = "<article class=\"lead-story\"><h1 class=\"lead-headline\">No stories yet</h1>\
            <p class=\"dek\">The press is warming up. First edition coming soon.</p></article>"
            .to_string();
    }

    let mut rows = String::new();
    if posts.is_empty() {
        rows.push_str("<p class=\"empty-state\">No stories published yet.</p>");
    }
    for post in &posts {
        let pt = tags_for_post(conn, post.id)?;
        rows.push_str(&index_row_html(post, &pt));
    }

    let mut cloud = String::from("<div class=\"tag-cloud\">");
    if tags.is_empty() {
        cloud.push_str("<p class=\"empty-state\">No tags yet.</p>");
    }
    for (tag, count) in &tags {
        cloud.push_str(&format!(
            "<a class=\"tag\" href=\"/tag/{}\">{} <span class=\"tag-count\">{}</span></a>",
            url_path_encode(tag),
            esc(tag),
            count
        ));
    }
    cloud.push_str("</div>");

    let about_blurb = {
        let about = setting(settings, "about", "");
        let text = excerpt(about, 240);
        if text.is_empty() {
            "a newspaper written from a phone".to_string()
        } else {
            text
        }
    };
    let mut social = String::new();
    let links = social_links_html(settings);
    if !links.is_empty() {
        social.push_str("<ul class=\"social-links\">");
        for (label, href) in &links {
            social.push_str(&format!(
                "<li><a href=\"{}\">{}</a></li>",
                esc(href),
                esc(label)
            ));
        }
        social.push_str("</ul>");
    }

    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"front\">{}<section class=\"index-block\">\
         <h2 class=\"index-title\">The index</h2><div class=\"story-index\">{}</div></section>\
         <aside class=\"front-side\"><h2 class=\"side-title\">Tags</h2>{}\
         <h2 class=\"side-title\">About this paper</h2><p class=\"about-blurb\">{}</p>{}\
         <p class=\"notes-count\">{} notes in the margin</p></aside></main>",
        lead_html, rows, cloud, esc(&about_blurb), social, notes_count
    );
    Ok(Response::html(200, shell(settings, user, session_token, "", &content)))
}

fn listing_page(
    title: &str,
    conn: &Connection,
    posts: &[Post],
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
) -> Result<Response, rusqlite::Error> {
    let mut rows = String::new();
    if posts.is_empty() {
        rows.push_str("<p class=\"empty-state\">Nothing filed under this heading yet.</p>");
    }
    for post in posts {
        let pt = tags_for_post(conn, post.id)?;
        rows.push_str(&index_row_html(post, &pt));
    }
    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"front\"><section class=\"index-block\">\
         <h1 class=\"index-title\">{}</h1><div class=\"story-index\">{}</div></section></main>",
        esc(title),
        rows
    );
    Ok(Response::html(200, shell(settings, user, session_token, title, &content)))
}

fn article_page(
    conn: &Connection,
    req: &Request,
    slug: &str,
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
) -> Result<Response, rusqlite::Error> {
    let post = match post_by_slug(conn, slug, true)? {
        Some(p) => p,
        None => return Ok(page_404(settings, user, session_token)),
    };
    let tags = tags_for_post(conn, post.id)?;
    let comments = comments_for_post(conn, post.id)?;
    let published = published_posts(conn)?;
    let mut newer: Option<&Post> = None;
    let mut older: Option<&Post> = None;
    if let Some(idx) = published.iter().position(|p| p.id == post.id) {
        if idx > 0 {
            newer = published.get(idx - 1);
        }
        if idx + 1 < published.len() {
            older = published.get(idx + 1);
        }
    }

    let (anon_val, anon_cookie) = effective_anon(req);
    let csrf = csrf_for(user, session_token, &anon_val);
    let is_admin = user.map(|u| u.role == "admin").unwrap_or(false);

    let dek = excerpt(&post.body_md, 200);
    let minutes = reading_minutes(&post.body_md);

    let mut foot = String::from("<div class=\"article-foot\">");
    foot.push_str(&tag_row_html(&tags));
    foot.push_str("<nav class=\"article-nav\">");
    if let Some(p) = newer {
        foot.push_str(&format!(
            "<a class=\"prev-next newer\" href=\"/post/{}\">Newer: {}</a>",
            url_path_encode(&p.slug),
            esc(&p.title)
        ));
    }
    if let Some(p) = older {
        foot.push_str(&format!(
            "<a class=\"prev-next older\" href=\"/post/{}\">Older: {}</a>",
            url_path_encode(&p.slug),
            esc(&p.title)
        ));
    }
    foot.push_str("</nav></div>");

    let share = format!(
        "<div class=\"share-row\"><a href=\"/rss.xml\">RSS</a>\
         <button type=\"button\" class=\"btn btn-quiet\" data-copy-link>Copy link</button>\
         <a href=\"/post/{}\">Permalink</a></div>",
        url_path_encode(&post.slug)
    );

    // Notes (comments)
    let mut notes_html = String::from("<section class=\"notes\" id=\"notes\"><h2 class=\"notes-title\">Notes on this article</h2>");
    if comments.is_empty() {
        notes_html.push_str("<p class=\"notes-empty\">No notes yet. Be the first reader to leave one in the margin.</p>");
    }
    for c in &comments {
        let admin_delete = if is_admin {
            format!(
                "<form method=\"post\" action=\"/admin/comments/{}/delete\" class=\"note-admin\">{}\
                 <button type=\"submit\" class=\"btn btn-danger\">Delete</button></form>",
                c.id,
                hidden_csrf(&csrf)
            )
        } else {
            String::new()
        };
        notes_html.push_str(&format!(
            "<article class=\"note\"><div class=\"note-head\">{}<span class=\"note-name\">{}</span>\
             <time class=\"note-time\" datetime=\"{}\">{}</time>{}</div>\
             <div class=\"note-body\">{}</div></article>",
            avatar_html(&c.name),
            esc(&c.name),
            format_iso_date(c.created_at),
            format_date(c.created_at),
            admin_delete,
            render_md(&c.body, false)
        ));
    }

    let name_field = match user {
        Some(u) => format!(
            "<p class=\"comment-as\">{}<span>{}</span></p>",
            avatar_html(&u.name),
            esc(&u.name)
        ),
        None => "<label class=\"field\"><span>Name</span>\
                 <input type=\"text\" name=\"name\" maxlength=\"60\" required></label>"
            .to_string(),
    };
    notes_html.push_str(&format!(
        "<form class=\"comment-form\" method=\"post\" action=\"/comments\">{}<input type=\"hidden\" name=\"post_id\" value=\"{}\">{}\
         <label class=\"field\"><span>Note</span>\
         <textarea name=\"body\" rows=\"4\" maxlength=\"4000\" required></textarea></label>\
         <p class=\"form-hint\">Markdown-lite: **bold**, *italic*, `code`, [link](url)</p>\
         <button type=\"submit\" class=\"btn btn-primary\">Add note</button></form></section>",
        name_field,
        post.id,
        hidden_csrf(&csrf)
    ));

    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"article-page\"><article class=\"article\">\
         <h1 class=\"article-headline\">{}</h1><p class=\"article-dek\">{}</p>{}\
         <div class=\"article-body\">{}</div>{}{}</article>{}</main>",
        esc(&post.title),
        esc(&dek),
        byline_html(&post.author_name, post.created_at, Some(minutes)),
        render_md(&post.body_md, true),
        share,
        foot,
        notes_html
    );
    let mut resp = Response::html(200, shell(settings, user, session_token, &post.title, &content));
    if let Some(cookie) = anon_cookie {
        resp.extra_headers.push(("Set-Cookie".to_string(), cookie));
    }
    Ok(resp)
}

fn escape_like(q: &str) -> String {
    let mut out = String::new();
    for c in q.chars() {
        if c == '\\' || c == '%' || c == '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn search_posts(conn: &Connection, q: &str) -> Result<Vec<Post>, rusqlite::Error> {
    let pattern = format!("%{}%", escape_like(q));
    let sql = format!(
        "{} WHERE p.status='published' AND (p.title LIKE ?1 ESCAPE '\\' OR p.body_md LIKE ?1 ESCAPE '\\') \
         ORDER BY p.created_at DESC, p.id DESC",
        POST_SELECT
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![pattern])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row_to_post(row)?);
    }
    Ok(out)
}

fn posts_by_tag(conn: &Connection, tag: &str) -> Result<Vec<Post>, rusqlite::Error> {
    let sql = format!(
        "{} JOIN post_tags pt ON pt.post_id = p.id \
         WHERE p.status='published' AND pt.tag=?1 ORDER BY p.created_at DESC, p.id DESC",
        POST_SELECT
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![tag])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(row_to_post(row)?);
    }
    Ok(out)
}

fn rss_feed(
    conn: &Connection,
    req: &Request,
    settings: &HashMap<String, String>,
) -> Result<Response, rusqlite::Error> {
    let host = req.header("host").unwrap_or("127.0.0.1:8080");
    let base = format!("http://{}", host);
    let site_title = setting(settings, "site_title", "vaibhav");
    let tagline = setting(settings, "tagline", "");
    let mut posts = published_posts(conn)?;
    posts.truncate(100);
    let mut items = String::new();
    for post in &posts {
        let link = format!("{}/post/{}", base, url_path_encode(&post.slug));
        let desc_plain: String = plain_text(&post.body_md).chars().take(200).collect();
        items.push_str(&format!(
            "<item><title>{}</title><link>{}</link><description>{}</description>\
             <pubDate>{}</pubDate><guid>{}</guid></item>",
            esc(&post.title),
            esc(&link),
            esc(&desc_plain),
            format_rfc822(post.created_at),
            esc(&link)
        ));
    }
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <rss version=\"2.0\"><channel><title>{}</title><link>{}/</link>\
         <description>{}</description>{}</channel></rss>",
        esc(site_title),
        esc(&base),
        esc(tagline),
        items
    );
    Ok(Response::text(200, xml, "application/rss+xml; charset=utf-8"))
}

fn about_page(
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
) -> Response {
    let about_raw = setting(settings, "about", "");
    let about_owned = {
        let t = about_raw.trim_start();
        match t.strip_prefix('#') {
            Some(rest) => rest
                .lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n")
                .trim_start()
                .to_string(),
            None => t.to_string(),
        }
    };
    let about = about_owned.as_str();
    let links = social_links_html(settings);
    let mut social = String::new();
    if !links.is_empty() {
        social.push_str("<ul class=\"social-links\">");
        for (label, href) in &links {
            social.push_str(&format!(
                "<li><a href=\"{}\">{}</a></li>",
                esc(href),
                esc(label)
            ));
        }
        social.push_str("</ul>");
    }
    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"article-page\"><article class=\"article\">\
         <h1 class=\"article-headline\">About</h1><div class=\"article-body\">{}</div>{}</article></main>",
        render_md(about, true),
        social
    );
    Response::html(200, shell(settings, user, session_token, "About", &content))
}

// Auth forms + handlers ------------------------------------------------------

fn auth_form_page(
    kind: &str, // "setup" | "login" | "register"
    settings: &HashMap<String, String>,
    user: Option<&User>,
    session_token: Option<&str>,
    error: Option<&str>,
    pref_name: &str,
    pref_email: &str,
    req: &Request,
) -> Response {
    let (anon_val, anon_cookie) = effective_anon(req);
    let csrf = csrf_for(user, session_token, &anon_val);
    let (title, heading, action, submit) = match kind {
        "setup" => ("Set up", "Set up this newspaper", "/setup", "Create the paper"),
        "register" => ("Join", "Join as a reader", "/register", "Create account"),
        _ => ("Sign in", "Sign in", "/login", "Sign in"),
    };
    let error_html = match error {
        Some(e) => format!("<p class=\"form-error\">{}</p>", esc(e)),
        None => String::new(),
    };
    let fields = if kind == "login" {
        format!(
            "<label class=\"field\"><span>Email or name</span>\
             <input type=\"text\" name=\"email\" value=\"{}\" autocomplete=\"username\" required></label>\
             <label class=\"field\"><span>Password</span>\
             <input type=\"password\" name=\"password\" autocomplete=\"current-password\" required></label>",
            esc(pref_email)
        )
    } else {
        format!(
            "<label class=\"field\"><span>Name</span>\
             <input type=\"text\" name=\"name\" value=\"{}\" autocomplete=\"name\" required></label>\
             <label class=\"field\"><span>Email (optional)</span>\
             <input type=\"email\" name=\"email\" value=\"{}\" autocomplete=\"email\"></label>\
             <label class=\"field\"><span>Password</span>\
             <input type=\"password\" name=\"password\" autocomplete=\"new-password\" required></label>\
             <p class=\"form-hint\">At least 6 characters. Stored only as a salted hash.</p>",
            esc(pref_name),
            esc(pref_email)
        )
    };
    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"front\"><form class=\"form-card\" method=\"post\" action=\"{}\">\
         <h1>{}</h1>{}{}{}<button type=\"submit\" class=\"btn btn-primary\">{}</button></form></main>",
        action,
        esc(heading),
        error_html,
        hidden_csrf(&csrf),
        fields,
        esc(submit)
    );
    let mut resp = Response::html(200, shell(settings, user, session_token, title, &content));
    if let Some(cookie) = anon_cookie {
        resp.extra_headers.push(("Set-Cookie".to_string(), cookie));
    }
    resp
}

fn create_user(
    conn: &Connection,
    name: &str,
    email: &str,
    password: &str,
    role: &str,
) -> Result<i64, rusqlite::Error> {
    let (hash, salt) = make_password(password);
    conn.execute(
        "INSERT INTO users(name, email, pass_hash, salt, role, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![name.trim(), email.trim(), hash, salt, role, now_unix()],
    )?;
    Ok(conn.last_insert_rowid())
}

fn login_redirect(user_role: &str) -> Response {
    if user_role == "admin" {
        Response::redirect303("/admin")
    } else {
        Response::redirect303("/")
    }
}

fn finish_login(conn: &Connection, user_id: i64, role: &str) -> Result<Response, rusqlite::Error> {
    let token = create_session(conn, user_id)?;
    let mut resp = login_redirect(role);
    resp.extra_headers
        .push(("Set-Cookie".to_string(), session_cookie_header(&token)));
    Ok(resp)
}

// Admin ----------------------------------------------------------------------

fn require_admin(
    user: Option<&User>,
    settings: &HashMap<String, String>,
    session_token: Option<&str>,
) -> Result<User, Response> {
    match user {
        None => Err(Response::redirect("/login")),
        Some(u) if u.role == "admin" => Ok(u.clone()),
        Some(_) => Err(page_403(settings, user, session_token)),
    }
}

fn media_rows(conn: &Connection) -> Result<Vec<MediaRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, filename, stored_name, content_type, size, created_at \
         FROM media ORDER BY created_at DESC, id DESC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(MediaRow {
            id: row.get(0)?,
            filename: row.get(1)?,
            stored_name: row.get(2)?,
            content_type: row.get(3)?,
            size: row.get(4)?,
            created_at: row.get(5)?,
        });
    }
    Ok(out)
}

fn admin_dashboard(
    app: &App,
    conn: &Connection,
    settings: &HashMap<String, String>,
    user: &User,
    session_token: Option<&str>,
) -> Result<Response, rusqlite::Error> {
    let csrf = session_token.map(csrf_token_for).unwrap_or_default();
    let published = count_where(conn, "SELECT COUNT(*) FROM posts WHERE status='published'");
    let drafts = count_where(conn, "SELECT COUNT(*) FROM posts WHERE status='draft'");
    let comments = count_where(conn, "SELECT COUNT(*) FROM comments");
    let media = count_where(conn, "SELECT COUNT(*) FROM media");
    let users = count_where(conn, "SELECT COUNT(*) FROM users");

    let posts = all_posts(conn)?;
    let mut rows = String::new();
    for p in &posts {
        rows.push_str(&format!(
            "<tr><td><a href=\"/admin/edit/{}\">{}</a></td><td>{}</td><td>{}</td>\
             <td><a class=\"btn btn-quiet\" href=\"/admin/edit/{}\">Edit</a></td>\
             <td><form method=\"post\" action=\"/admin/posts/{}/delete\" \
             onsubmit=\"return confirm('Delete this post?')\">{}\
             <button type=\"submit\" class=\"btn btn-danger\">Delete</button></form></td></tr>",
            p.id,
            esc(&p.title),
            esc(&p.status),
            format_date(p.updated_at),
            p.id,
            p.id,
            hidden_csrf(&csrf)
        ));
    }
    if posts.is_empty() {
        rows.push_str("<tr><td colspan=\"5\">No posts yet.</td></tr>");
    }

    let media_list = media_rows(conn)?;
    let mut media_html = String::new();
    if media_list.is_empty() {
        media_html.push_str("<p class=\"empty-state\">No media uploaded yet.</p>");
    }
    for m in &media_list {
        media_html.push_str(&format!(
            "<li><a href=\"/media/{}\">{}</a> <span class=\"media-meta\">{}, {}</span></li>",
            url_path_encode(&m.stored_name),
            esc(&m.filename),
            esc(&m.content_type),
            format_size(m.size)
        ));
    }

    let max_mb = app.max_upload_bytes / (1024 * 1024);
    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"admin-page\"><h1 class=\"admin-title\">The admin desk</h1>\
         <div class=\"stat-row\">\
         <div class=\"stat\"><span class=\"stat-num\">{}</span><span class=\"stat-label\">Published</span></div>\
         <div class=\"stat\"><span class=\"stat-num\">{}</span><span class=\"stat-label\">Drafts</span></div>\
         <div class=\"stat\"><span class=\"stat-num\">{}</span><span class=\"stat-label\">Notes</span></div>\
         <div class=\"stat\"><span class=\"stat-num\">{}</span><span class=\"stat-label\">Media</span></div>\
         <div class=\"stat\"><span class=\"stat-num\">{}</span><span class=\"stat-label\">Users</span></div>\
         </div>\
         <p><a class=\"btn btn-primary\" href=\"/admin/new\">New post</a></p>\
         <h2 class=\"admin-section\">Posts</h2>\
         <table class=\"admin-table\"><thead><tr><th>Title</th><th>Status</th><th>Updated</th><th></th><th></th></tr></thead>\
         <tbody>{}</tbody></table>\
         <h2 class=\"admin-section\" id=\"media\">Media</h2>\
         <ul class=\"media-list\">{}</ul>\
         <form class=\"form-card\" method=\"post\" action=\"/admin/upload\" enctype=\"multipart/form-data\">\
         <h3>Upload media</h3>{}\
         <label class=\"field\"><span>File</span><input type=\"file\" name=\"file\" required></label>\
         <p class=\"form-hint\">Images png jpg jpeg gif webp svg, video mp4 webm, audio mp3, pdf txt md. Max {} MB.</p>\
         <button type=\"submit\" class=\"btn btn-primary\">Upload</button></form>\
         <h2 class=\"admin-section\" id=\"settings\">Settings</h2>\
         <form class=\"form-card\" method=\"post\" action=\"/admin/settings\">{}\
         <label class=\"field\"><span>Site title</span><input type=\"text\" name=\"site_title\" value=\"{}\"></label>\
         <label class=\"field\"><span>Tagline</span><input type=\"text\" name=\"tagline\" value=\"{}\"></label>\
         <label class=\"field\"><span>About (markdown-lite)</span><textarea name=\"about\" rows=\"6\">{}</textarea></label>\
         <label class=\"field\"><span>GitHub URL</span><input type=\"text\" name=\"github\" value=\"{}\"></label>\
         <label class=\"field\"><span>GitLab URL</span><input type=\"text\" name=\"gitlab\" value=\"{}\"></label>\
         <label class=\"field\"><span>Hugging Face URL</span><input type=\"text\" name=\"huggingface\" value=\"{}\"></label>\
         <label class=\"field\"><span>Email</span><input type=\"text\" name=\"email\" value=\"{}\"></label>\
         <button type=\"submit\" class=\"btn btn-primary\">Save settings</button></form></main>",
        published,
        drafts,
        comments,
        media,
        users,
        rows,
        media_html,
        hidden_csrf(&csrf),
        max_mb,
        hidden_csrf(&csrf),
        esc(setting(settings, "site_title", "vaibhav")),
        esc(setting(settings, "tagline", "")),
        esc(setting(settings, "about", "")),
        esc(setting(settings, "github", "")),
        esc(setting(settings, "gitlab", "")),
        esc(setting(settings, "huggingface", "")),
        esc(setting(settings, "email", ""))
    );
    Ok(Response::html(200, shell(settings, Some(user), session_token, "Admin", &content)))
}

fn editor_page(
    conn: &Connection,
    settings: &HashMap<String, String>,
    user: &User,
    session_token: Option<&str>,
    existing: Option<&Post>,
) -> Result<Response, rusqlite::Error> {
    let csrf = session_token.map(csrf_token_for).unwrap_or_default();
    let (action, title, slug, tags_str, body, status) = match existing {
        Some(p) => (
            format!("/admin/posts/{}", p.id),
            p.title.clone(),
            p.slug.clone(),
            tags_for_post(conn, p.id)?.join(", "),
            p.body_md.clone(),
            p.status.clone(),
        ),
        None => (
            "/admin/posts".to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            "draft".to_string(),
        ),
    };
    let heading = if existing.is_some() { "Edit post" } else { "New post" };
    let draft_sel = if status == "draft" { " selected" } else { "" };
    let pub_sel = if status == "published" { " selected" } else { "" };
    let content = format!(
        "<main id=\"content\" tabindex=\"-1\" class=\"admin-page\"><h1 class=\"admin-title\">{}</h1>\
         <form class=\"editor-form\" method=\"post\" action=\"{}\">{}\
         <label class=\"field\"><span>Title</span><input type=\"text\" name=\"title\" value=\"{}\" required></label>\
         <label class=\"field\"><span>Slug (optional)</span><input type=\"text\" name=\"slug\" value=\"{}\" placeholder=\"auto from title\"></label>\
         <label class=\"field\"><span>Tags (comma separated)</span><input type=\"text\" name=\"tags\" value=\"{}\"></label>\
         <label class=\"field\"><span>Status</span><select name=\"status\">\
         <option value=\"draft\"{}>Draft</option><option value=\"published\"{}>Published</option></select></label>\
         <label class=\"field\"><span>Body</span>\
         <textarea id=\"body\" name=\"body\" rows=\"18\" data-preview=\"editor-preview\">{}</textarea></label>\
         <p class=\"form-hint\">Markdown-lite: # heading, **bold**, *italic*, `code`, ``` fences, - lists, &gt; quote, [link](url), ![alt](/media/file), --- rule.</p>\
         <div class=\"editor-preview\" id=\"editor-preview\" data-preview-for=\"body\"></div>\
         <button type=\"submit\" class=\"btn btn-primary\">Save</button> \
         <a class=\"btn btn-quiet\" href=\"/admin\">Back to admin</a></form></main>",
        esc(heading),
        esc(&action),
        hidden_csrf(&csrf),
        esc(&title),
        esc(&slug),
        esc(&tags_str),
        draft_sel,
        pub_sel,
        esc(&body)
    );
    Ok(Response::html(200, shell(settings, Some(user), session_token, heading, &content)))
}

fn validate_post_form(form: &FormData) -> Result<(String, String, String, Vec<String>), String> {
    let title = form.get("title").unwrap_or("").trim().to_string();
    if title.is_empty() {
        return Err("A title is required.".to_string());
    }
    if title.chars().count() > 200 {
        return Err("Title is too long (max 200 characters).".to_string());
    }
    let body = form.get("body").unwrap_or("").to_string();
    if body.chars().count() > 200_000 {
        return Err("Body is too long.".to_string());
    }
    let status_raw = form.get("status").unwrap_or("draft").trim();
    let status = if status_raw == "published" {
        "published".to_string()
    } else {
        "draft".to_string()
    };
    let tags = parse_tags(form.get("tags").unwrap_or(""));
    Ok((title, body, status, tags))
}

fn desired_slug(conn: &Connection, title: &str, given: &str, exclude: Option<i64>) -> Result<String, rusqlite::Error> {
    let base = if given.trim().is_empty() {
        slugify(title)
    } else {
        slugify(given)
    };
    unique_slug(conn, &base, exclude)
}

// Preview --------------------------------------------------------------------

fn json_string_value(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let start = raw.find(&needle)?;
    let rest = &raw[start + needle.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Some(cp) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(cp);
                    }
                }
                Some(other) => out.push(other),
                None => break,
            },
            _ => out.push(c),
        }
    }
    None
}

fn preview_handler(
    req: &Request,
    user: Option<&User>,
    session_token: Option<&str>,
    settings: &HashMap<String, String>,
) -> Response {
    let is_admin = user.map(|u| u.role == "admin").unwrap_or(false);
    if !is_admin {
        return page_403(settings, user, session_token);
    }
    let form = parse_form(req);
    let expected = session_token.map(csrf_token_for).unwrap_or_default();
    if !csrf_ok(req, &form, &expected) {
        return Response::text(403, "Forbidden".to_string(), "text/plain; charset=utf-8");
    }
    let raw = String::from_utf8_lossy(&req.body).into_owned();
    let text = form
        .get("body")
        .or_else(|| form.get("text"))
        .or_else(|| form.get("content"))
        .map(|s| s.to_string())
        .or_else(|| json_string_value(&raw, "body"))
        .or_else(|| json_string_value(&raw, "text"))
        .unwrap_or(raw);
    if text.len() > 1_000_000 {
        return Response::text(413, "Too large".to_string(), "text/plain; charset=utf-8");
    }
    Response::text(200, render_md(&text, true), "text/html; charset=utf-8")
}

// Comments -------------------------------------------------------------------

fn create_comment(
    conn: &Connection,
    req: &Request,
    user: Option<&User>,
    session_token: Option<&str>,
    settings: &HashMap<String, String>,
) -> Result<Response, rusqlite::Error> {
    let form = parse_form(req);
    let (anon_val, _) = effective_anon(req);
    let expected = csrf_for(user, session_token, &anon_val);
    if !csrf_ok(req, &form, &expected) {
        return Ok(page_403(settings, user, session_token));
    }
    let post_id: i64 = form.get("post_id").unwrap_or("").trim().parse().unwrap_or(0);
    let post = match post_by_id(conn, post_id)? {
        Some(p) if p.status == "published" => p,
        _ => return Ok(page_404(settings, user, session_token)),
    };
    let body = form.get("body").unwrap_or("").trim().to_string();
    let (name, user_id) = match user {
        Some(u) => (u.name.clone(), Some(u.id)),
        None => (form.get("name").unwrap_or("").trim().to_string(), None),
    };
    if name.is_empty() {
        return Ok(Response::text(400, "A name is required.".to_string(), "text/plain; charset=utf-8"));
    }
    if name.chars().count() > 60 {
        return Ok(Response::text(400, "Name is too long (max 60).".to_string(), "text/plain; charset=utf-8"));
    }
    if body.is_empty() {
        return Ok(Response::text(400, "The note body is empty.".to_string(), "text/plain; charset=utf-8"));
    }
    if body.chars().count() > 4000 {
        return Ok(Response::text(400, "Note is too long (max 4000 characters).".to_string(), "text/plain; charset=utf-8"));
    }
    conn.execute(
        "INSERT INTO comments(post_id, user_id, name, body, created_at) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![post.id, user_id, name, body, now_unix()],
    )?;
    Ok(Response::redirect303(&format!("/post/{}#notes", url_path_encode(&post.slug))))
}

// Upload ---------------------------------------------------------------------

fn upload_media(
    app: &App,
    conn: &Connection,
    req: &Request,
    user: &User,
    session_token: Option<&str>,
    settings: &HashMap<String, String>,
) -> Result<Response, rusqlite::Error> {
    let form = parse_form(req);
    let expected = session_token.map(csrf_token_for).unwrap_or_default();
    if !csrf_ok(req, &form, &expected) {
        return Ok(page_403(settings, Some(user), session_token));
    }
    let file = match form.files.iter().find(|f| f.field == "file").or_else(|| form.files.first()) {
        Some(f) => f,
        None => return Ok(Response::redirect303("/admin#media")),
    };
    if file.data.len() as u64 > app.max_upload_bytes {
        return Ok(Response::html(
            413,
            shell(settings, Some(user), session_token, "Upload",
                "<main id=\"content\" tabindex=\"-1\" class=\"front\"><article class=\"lead-story\"><h1 class=\"headline\">File too large</h1>\
                 <p class=\"dek\">That file exceeds the upload limit.</p><p><a href=\"/admin#media\">Back to media</a></p></article></main>"),
        ));
    }
    let clean_name = sanitize_filename(&file.filename);
    let ext = extension_of(&clean_name);
    if !is_allowed_media_ext(&ext) {
        return Ok(Response::html(
            415,
            shell(settings, Some(user), session_token, "Upload",
                "<main id=\"content\" tabindex=\"-1\" class=\"front\"><article class=\"lead-story\"><h1 class=\"headline\">Unsupported file type</h1>\
                 <p class=\"dek\">Allowed: png jpg jpeg gif webp svg mp4 webm mp3 pdf txt md.</p><p><a href=\"/admin#media\">Back to media</a></p></article></main>"),
        ));
    }
    // Dedup stored name: timestamp-random-clean, then -2, -3...
    let stamp = now_unix();
    let rand_part = random_hex(4);
    let mut stored = format!("{}-{}-{}", stamp, rand_part, clean_name);
    let mut n = 2u32;
    while app.uploads.join(&stored).exists()
        || count_where(conn, &format!("SELECT COUNT(*) FROM media WHERE stored_name='{}'", stored.replace('\'', "''"))) > 0
    {
        let stem = format!("{}-{}-{}", stamp, rand_part, sanitize_filename(&clean_name));
        let (base_name, ext_part) = match stem.rsplit_once('.') {
            Some((b, e)) => (b.to_string(), format!(".{}", e)),
            None => (stem.clone(), String::new()),
        };
        stored = format!("{}-{}{}", base_name, n, ext_part);
        n += 1;
    }
    let path = app.uploads.join(&stored);
    if let Err(e) = std::fs::write(&path, &file.data) {
        eprintln!("upload write failed: {}", e);
        return Ok(internal_error(&"could not store the uploaded file"));
    }
    let ctype = media_content_type(&stored).to_string();
    if let Err(e) = conn.execute(
        "INSERT INTO media(filename, stored_name, content_type, size, uploaded_by, created_at) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![clean_name, stored, ctype, file.data.len() as i64, user.id, now_unix()],
    ) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(Response::redirect303("/admin#media"))
}

// Dispatch -------------------------------------------------------------------

fn known_path(segments: &[String]) -> bool {
    match segments.len() {
        0 => true,
        1 => matches!(
            segments[0].as_str(),
            "about" | "login" | "setup" | "register" | "logout" | "admin" | "search" | "comments" | "rss.xml" | "style.css" | "app.js"
        ),
        2 => matches!(segments[0].as_str(), "post" | "tag" | "admin" | "media" | "api"),
        3 => segments[0] == "admin" && segments[1] == "edit",
        4 => segments[0] == "admin"
            && (segments[1] == "posts" && segments[3] == "delete"
                || segments[1] == "comments" && segments[3] == "delete"),
        _ => false,
    }
}

fn asset_etag(body: &str) -> String {
    let digest = sha256(body.as_bytes());
    format!("\"{}\"", hex_encode(&digest[..16]))
}

fn if_none_match_matches(req: &Request, etag: &str) -> bool {
    let inner = etag.trim_matches('"');
    match req.header("if-none-match") {
        Some(value) => value.split(',').any(|candidate| {
            let candidate = candidate.trim();
            if candidate == "*" {
                return true;
            }
            let candidate = candidate
                .strip_prefix("W/")
                .or_else(|| candidate.strip_prefix("w/"))
                .unwrap_or(candidate)
                .trim();
            candidate == etag || candidate == inner || candidate.trim_matches('"') == inner
        }),
        None => false,
    }
}

fn dispatch(app: &App, req: &Request) -> Result<Response, rusqlite::Error> {
    let conn = open_db(&app.db_path)?;
    let settings = get_settings(&conn)?;
    let session_token = req.cookie(SESSION_COOKIE).map(|s| s.to_string());
    let user = current_user(&conn, session_token.as_deref())?;
    let user_ref = user.as_ref();
    let seg: Vec<&str> = req.segments.iter().map(|s| s.as_str()).collect();
    // HEAD is GET without a body; write_response suppresses the body.
    let method = if req.method == "HEAD" { "GET" } else { req.method.as_str() };

    // Assets (no DB state needed beyond the layout-free response)
    if seg == ["style.css"] {
        if method != "GET" {
            return Ok(Response::text(405, "Method not allowed".to_string(), "text/plain; charset=utf-8"));
        }
        let etag = asset_etag(STYLE_CSS);
        if if_none_match_matches(req, &etag) {
            return Ok(Response::not_modified(&etag, "text/css; charset=utf-8"));
        }
        return Ok(Response::text(200, STYLE_CSS.to_string(), "text/css; charset=utf-8")
            .with_header("Cache-Control", "no-cache")
            .with_header("ETag", &etag));
    }
    if seg == ["app.js"] {
        if method != "GET" {
            return Ok(Response::text(405, "Method not allowed".to_string(), "text/plain; charset=utf-8"));
        }
        let etag = asset_etag(APP_JS);
        if if_none_match_matches(req, &etag) {
            return Ok(Response::not_modified(&etag, "text/javascript; charset=utf-8"));
        }
        return Ok(Response::text(200, APP_JS.to_string(), "text/javascript; charset=utf-8")
            .with_header("Cache-Control", "no-cache")
            .with_header("ETag", &etag));
    }

    match (method, seg.as_slice()) {
        ("GET", []) => front_page(&conn, &settings, user_ref, session_token.as_deref()),
        ("GET", ["post", slug]) => article_page(&conn, req, slug, &settings, user_ref, session_token.as_deref()),
        ("GET", ["tag", tag]) => {
            let tag_norm = sanitize_tag(tag);
            let posts = posts_by_tag(&conn, &tag_norm)?;
            listing_page(&format!("Tag: {}", tag_norm), &conn, &posts, &settings, user_ref, session_token.as_deref())
        }
        ("GET", ["search"]) => {
            let q = req.query("q").unwrap_or_default();
            if q.trim().is_empty() {
                listing_page("Search", &conn, &[], &settings, user_ref, session_token.as_deref())
            } else {
                let posts = search_posts(&conn, q.trim())?;
                listing_page(&format!("Search: {}", q.trim()), &conn, &posts, &settings, user_ref, session_token.as_deref())
            }
        }
        ("GET", ["rss.xml"]) => rss_feed(&conn, req, &settings),
        ("GET", ["about"]) => Ok(about_page(&settings, user_ref, session_token.as_deref())),
        ("GET", ["media", stored]) => {
            if method != "GET" {
                return Ok(Response::text(405, "Method not allowed".to_string(), "text/plain; charset=utf-8"));
            }
            let safe = sanitize_filename(stored);
            if safe != *stored || stored.contains("..") {
                return Ok(page_404(&settings, user_ref, session_token.as_deref()));
            }
            let path = app.uploads.join(&safe);
            match std::fs::read(&path) {
                Ok(bytes) => Ok(Response {
                    status: 200,
                    content_type: media_content_type(&safe).to_string(),
                    body: bytes,
                    extra_headers: vec![("Cache-Control".to_string(), "public, max-age=86400".to_string())],
                }),
                Err(_) => Ok(page_404(&settings, user_ref, session_token.as_deref())),
            }
        }
        ("GET", ["login"]) => {
            if count_where(&conn, "SELECT COUNT(*) FROM users") == 0 {
                return Ok(Response::redirect("/setup"));
            }
            Ok(auth_form_page("login", &settings, user_ref, session_token.as_deref(), None, "", "", req))
        }
        ("GET", ["setup"]) => {
            if count_where(&conn, "SELECT COUNT(*) FROM users") > 0 {
                return Ok(Response::redirect("/login"));
            }
            Ok(auth_form_page("setup", &settings, user_ref, session_token.as_deref(), None, "", "", req))
        }
        ("GET", ["register"]) => {
            if count_where(&conn, "SELECT COUNT(*) FROM users") == 0 {
                return Ok(Response::redirect("/setup"));
            }
            Ok(auth_form_page("register", &settings, user_ref, session_token.as_deref(), None, "", "", req))
        }
        ("POST", ["setup"]) => {
            if count_where(&conn, "SELECT COUNT(*) FROM users") > 0 {
                return Ok(Response::redirect("/login"));
            }
            let form = parse_form(req);
            let name = form.get("name").unwrap_or("").trim().to_string();
            let email = form.get("email").unwrap_or("").trim().to_string();
            let password = form.get("password").unwrap_or("").to_string();
            if name.is_empty() || password.is_empty() {
                return Ok(auth_form_page("setup", &settings, user_ref, session_token.as_deref(),
                    Some("Name and password are required."), &name, &email, req));
            }
            if password.chars().count() < 6 {
                return Ok(auth_form_page("setup", &settings, user_ref, session_token.as_deref(),
                    Some("Password must be at least 6 characters."), &name, &email, req));
            }
            let uid = create_user(&conn, &name, &email, &password, "admin")?;
            // First run: seed the three labelled sample posts now that an author exists.
            let seeded = get_setting(&conn, "samples_seeded").unwrap_or_default();
            if seeded != "1" && count_where(&conn, "SELECT COUNT(*) FROM posts") == 0 {
                seed_sample_posts(&conn, uid)?;
                conn.execute("UPDATE settings SET value='1' WHERE key='samples_seeded'", [])?;
            }
            finish_login(&conn, uid, "admin")
        }
        ("POST", ["register"]) => {
            if count_where(&conn, "SELECT COUNT(*) FROM users") == 0 {
                return Ok(Response::redirect("/setup"));
            }
            let form = parse_form(req);
            let name = form.get("name").unwrap_or("").trim().to_string();
            let email = form.get("email").unwrap_or("").trim().to_string();
            let password = form.get("password").unwrap_or("").to_string();
            if name.is_empty() || password.is_empty() {
                return Ok(auth_form_page("register", &settings, user_ref, session_token.as_deref(),
                    Some("Name and password are required."), &name, &email, req));
            }
            if password.chars().count() < 6 {
                return Ok(auth_form_page("register", &settings, user_ref, session_token.as_deref(),
                    Some("Password must be at least 6 characters."), &name, &email, req));
            }
            if !email.is_empty() {
                let exists: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM users WHERE lower(email)=lower(?1)",
                    params![email],
                    |r| r.get(0),
                )?;
                if exists > 0 {
                    return Ok(auth_form_page("register", &settings, user_ref, session_token.as_deref(),
                        Some("That email is already registered. Sign in instead."), &name, &email, req));
                }
            }
            let uid = create_user(&conn, &name, &email, &password, "reader")?;
            finish_login(&conn, uid, "reader")
        }
        ("POST", ["login"]) => {
            let form = parse_form(req);
            let identifier = form
                .get("email")
                .or_else(|| form.get("identifier"))
                .or_else(|| form.get("name"))
                .unwrap_or("")
                .trim()
                .to_string();
            let password = form.get("password").unwrap_or("").to_string();
            let found: Option<(i64, String, String, String)> = {
                let mut stmt = conn.prepare(
                    "SELECT id, pass_hash, salt, role FROM users \
                     WHERE lower(email)=lower(?1) OR name=?1 LIMIT 1",
                )?;
                let mut rows = stmt.query(params![identifier])?;
                match rows.next()? {
                    Some(row) => Some((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    None => None,
                }
            };
            match found {
                Some((uid, hash, salt, role)) if verify_password(&password, &hash, &salt) => {
                    finish_login(&conn, uid, &role)
                }
                _ => Ok(auth_form_page("login", &settings, user_ref, session_token.as_deref(),
                    Some("Invalid email/name or password."), "", &identifier, req)),
            }
        }
        ("POST", ["logout"]) => {
            let form = parse_form(req);
            if let Some(tok) = session_token.as_deref() {
                let expected = csrf_token_for(tok);
                if user.is_some() && !csrf_ok(req, &form, &expected) {
                    return Ok(page_403(&settings, user_ref, session_token.as_deref()));
                }
                let _ = conn.execute(
                    "DELETE FROM sessions WHERE token_hash=?1",
                    params![sha256_hex(tok.as_bytes())],
                );
            }
            let mut resp = Response::redirect303("/");
            resp.extra_headers.push(("Set-Cookie".to_string(), clear_session_cookie_header()));
            Ok(resp)
        }
        ("GET", ["admin"]) => {
            match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => Ok(resp),
                Ok(u) => admin_dashboard(app, &conn, &settings, &u, session_token.as_deref()),
            }
        }
        ("GET", ["admin", "new"]) => {
            match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => Ok(resp),
                Ok(u) => editor_page(&conn, &settings, &u, session_token.as_deref(), None),
            }
        }
        ("GET", ["admin", "edit", id_str]) => {
            match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => Ok(resp),
                Ok(u) => {
                    let id: i64 = id_str.parse().unwrap_or(0);
                    match post_by_id(&conn, id)? {
                        Some(post) => {
                            editor_page(&conn, &settings, &u, session_token.as_deref(), Some(&post))
                        }
                        None => Ok(page_404(&settings, user_ref, session_token.as_deref())),
                    }
                }
            }
        }
        ("POST", ["admin", "posts"]) => {
            let u = match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => return Ok(resp),
                Ok(u) => u,
            };
            let form = parse_form(req);
            let expected = session_token.as_deref().map(csrf_token_for).unwrap_or_default();
            if !csrf_ok(req, &form, &expected) {
                return Ok(page_403(&settings, Some(&u), session_token.as_deref()));
            }
            match validate_post_form(&form) {
                Err(msg) => Ok(Response::html(400, shell(&settings, Some(&u), session_token.as_deref(), "Post",
                    &format!("<main id=\"content\" tabindex=\"-1\" class=\"front\"><p class=\"form-error\">{}</p><p><a href=\"/admin/new\">Back to the editor</a></p></main>", esc(&msg))))),
                Ok((title, body, status, tags)) => {
                    let slug = desired_slug(&conn, &title, form.get("slug").unwrap_or(""), None)?;
                    let now = now_unix();
                    conn.execute(
                        "INSERT INTO posts(slug, title, body_md, status, author_id, created_at, updated_at) \
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                        params![slug, title, body, status, u.id, now],
                    )?;
                    let pid = conn.last_insert_rowid();
                    set_post_tags(&conn, pid, &tags)?;
                    Ok(Response::redirect303("/admin"))
                }
            }
        }
        ("POST", ["admin", "posts", id_str]) => {
            let u = match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => return Ok(resp),
                Ok(u) => u,
            };
            let form = parse_form(req);
            let expected = session_token.as_deref().map(csrf_token_for).unwrap_or_default();
            if !csrf_ok(req, &form, &expected) {
                return Ok(page_403(&settings, Some(&u), session_token.as_deref()));
            }
            let id: i64 = id_str.parse().unwrap_or(0);
            let existing = match post_by_id(&conn, id)? {
                Some(p) => p,
                None => return Ok(page_404(&settings, Some(&u), session_token.as_deref())),
            };
            match validate_post_form(&form) {
                Err(msg) => Ok(Response::html(400, shell(&settings, Some(&u), session_token.as_deref(), "Post",
                    &format!("<main id=\"content\" tabindex=\"-1\" class=\"front\"><p class=\"form-error\">{}</p><p><a href=\"/admin/edit/{}\">Back to the editor</a></p></main>", esc(&msg), id)))),
                Ok((title, body, status, tags)) => {
                    let given_slug = form.get("slug").unwrap_or("");
                    let new_slug = if given_slug.trim().is_empty() {
                        existing.slug.clone()
                    } else {
                        desired_slug(&conn, &title, given_slug, Some(id))?
                    };
                    conn.execute(
                        "UPDATE posts SET slug=?1, title=?2, body_md=?3, status=?4, updated_at=?5 WHERE id=?6",
                        params![new_slug, title, body, status, now_unix(), id],
                    )?;
                    set_post_tags(&conn, id, &tags)?;
                    Ok(Response::redirect303("/admin"))
                }
            }
        }
        ("POST", ["admin", "posts", id_str, "delete"]) => {
            let u = match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => return Ok(resp),
                Ok(u) => u,
            };
            let form = parse_form(req);
            let expected = session_token.as_deref().map(csrf_token_for).unwrap_or_default();
            if !csrf_ok(req, &form, &expected) {
                return Ok(page_403(&settings, Some(&u), session_token.as_deref()));
            }
            let id: i64 = id_str.parse().unwrap_or(0);
            conn.execute("DELETE FROM posts WHERE id=?1", params![id])?;
            Ok(Response::redirect303("/admin"))
        }
        ("POST", ["admin", "comments", id_str, "delete"]) => {
            let u = match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => return Ok(resp),
                Ok(u) => u,
            };
            let form = parse_form(req);
            let expected = session_token.as_deref().map(csrf_token_for).unwrap_or_default();
            if !csrf_ok(req, &form, &expected) {
                return Ok(page_403(&settings, Some(&u), session_token.as_deref()));
            }
            let id: i64 = id_str.parse().unwrap_or(0);
            let post_slug: Option<String> = {
                let mut stmt = conn.prepare(
                    "SELECT p.slug FROM comments c JOIN posts p ON p.id=c.post_id WHERE c.id=?1",
                )?;
                let mut rows = stmt.query(params![id])?;
                match rows.next()? {
                    Some(row) => Some(row.get(0)?),
                    None => None,
                }
            };
            conn.execute("DELETE FROM comments WHERE id=?1", params![id])?;
            match post_slug {
                Some(slug) => Ok(Response::redirect303(&format!("/post/{}#notes", url_path_encode(&slug)))),
                None => Ok(Response::redirect303("/admin")),
            }
        }
        ("POST", ["admin", "upload"]) => {
            match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => Ok(resp),
                Ok(u) => upload_media(app, &conn, req, &u, session_token.as_deref(), &settings),
            }
        }
        ("POST", ["admin", "settings"]) => {
            let u = match require_admin(user_ref, &settings, session_token.as_deref()) {
                Err(resp) => return Ok(resp),
                Ok(u) => u,
            };
            let form = parse_form(req);
            let expected = session_token.as_deref().map(csrf_token_for).unwrap_or_default();
            if !csrf_ok(req, &form, &expected) {
                return Ok(page_403(&settings, Some(&u), session_token.as_deref()));
            }
            for key in ["site_title", "tagline", "about", "github", "gitlab", "huggingface", "email"] {
                if let Some(v) = form.get(key) {
                    conn.execute(
                        "INSERT INTO settings(key, value) VALUES(?1, ?2) \
                         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        params![key, v.trim()],
                    )?;
                }
            }
            Ok(Response::redirect303("/admin#settings"))
        }
        ("POST", ["comments"]) => {
            create_comment(&conn, req, user_ref, session_token.as_deref(), &settings)
        }
        ("POST", ["api", "preview"]) => Ok(preview_handler(req, user_ref, session_token.as_deref(), &settings)),
        _ => {
            if known_path(&req.segments) {
                Ok(Response::text(405, "Method not allowed".to_string(), "text/plain; charset=utf-8")
                    .with_header("Allow", "GET, HEAD, POST"))
            } else {
                Ok(page_404(&settings, user_ref, session_token.as_deref()))
            }
        }
    }
}

fn handle_connection(mut stream: std::net::TcpStream, app: Arc<App>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_stream);
    let max_body = app.max_upload_bytes.saturating_add(4 * 1024 * 1024);
    let req_result = read_request(&mut reader, max_body);
    let req = match req_result {
        None => return, // clean empty connection
        Some(Err(resp)) => {
            write_response(&mut stream, &resp, false);
            return;
        }
        Some(Ok(r)) => r,
    };
    let resp = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(&app, &req)
    })) {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => internal_error(&e),
        Err(_) => internal_error(&"panic while handling request"),
    };
    write_response(&mut stream, &resp, req.method == "HEAD");
}

fn main() {
    // ---- CLI options: --port / --addr / --help (flags override BLOG_ADDR) ----
    let mut cli_port: Option<u16> = None;
    let mut cli_addr: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "-h" || a == "--help" {
            println!(
                "pocketpress - a newspaper blog in one binary\n\nUSAGE:\n  pocketpress [--port N] [--addr HOST:PORT]\n\nOPTIONS:\n  --port N         port to listen on (default 8080). If it is busy and\n                   you are in a terminal, pocketpress asks for another.\n  --addr HOST:PORT full listen address (default 127.0.0.1:8080)\n  -h, --help       show this help\n\nENVIRONMENT:\n  BLOG_ADDR=HOST:PORT    same as --addr (a flag overrides the env var)\n  BLOG_DATA=DIR          data directory (default ./data)\n  BLOG_MAX_UPLOAD_MB=N   upload size cap in MB (default 25)\n\nExamples:\n  pocketpress --port 9000\n  BLOG_ADDR=127.0.0.1:3000 pocketpress\n"
            );
            return;
        } else if a == "--port" {
            match args.next().and_then(|v| v.parse::<u16>().ok()).filter(|p| *p > 0) {
                Some(p) => cli_port = Some(p),
                None => {
                    eprintln!("--port needs a number between 1 and 65535");
                    std::process::exit(2);
                }
            }
        } else if let Some(v) = a.strip_prefix("--port=") {
            match v.parse::<u16>().ok().filter(|p| *p > 0) {
                Some(p) => cli_port = Some(p),
                None => {
                    eprintln!("--port needs a number between 1 and 65535");
                    std::process::exit(2);
                }
            }
        } else if a == "--addr" {
            match args.next() {
                Some(v) => cli_addr = Some(v),
                None => {
                    eprintln!("--addr needs a HOST:PORT value");
                    std::process::exit(2);
                }
            }
        } else if let Some(v) = a.strip_prefix("--addr=") {
            cli_addr = Some(v.to_string());
        } else {
            eprintln!("unknown argument: {}\ntry: pocketpress --help", a);
            std::process::exit(2);
        }
    }
    // Resolve listen host/port: --addr > BLOG_ADDR > 127.0.0.1:8080,
    // with --port overriding just the port part.
    let chosen = cli_addr
        .or_else(|| std::env::var("BLOG_ADDR").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let (host, mut port): (String, u16) = match chosen.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(p) if p > 0 => (h.to_string(), p),
            _ => {
                eprintln!("could not parse a port from address '{}' (expected HOST:PORT)", chosen);
                std::process::exit(2);
            }
        },
        None => match chosen.trim().parse::<u16>() {
            Ok(p) if p > 0 => ("127.0.0.1".to_string(), p),
            _ => {
                eprintln!("could not parse address '{}' (expected HOST:PORT or a port number)", chosen);
                std::process::exit(2);
            }
        },
    };
    if let Some(p) = cli_port {
        port = p;
    }
    // For TcpListener::bind((host, port)) an IPv6 host wants no brackets.
    let bind_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let data_dir = std::env::var("BLOG_DATA").unwrap_or_else(|_| "./data".to_string());
    let max_mb: u64 = std::env::var("BLOG_MAX_UPLOAD_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(25)
        .clamp(1, 1024);

    let data_path = PathBuf::from(&data_dir);
    let uploads = data_path.join("uploads");
    if let Err(e) = std::fs::create_dir_all(&uploads) {
        eprintln!("could not create uploads dir {}: {}", uploads.display(), e);
        std::process::exit(1);
    }
    if let Err(e) = std::fs::create_dir_all(&data_path) {
        eprintln!("could not create data dir {}: {}", data_path.display(), e);
        std::process::exit(1);
    }

    let app = Arc::new(App {
        db_path: data_path.join("blog.db"),
        uploads,
        max_upload_bytes: max_mb * 1024 * 1024,
    });

    if let Err(e) = init_db(&app) {
        eprintln!("database init failed: {}", e);
        std::process::exit(1);
    }

    // Bind, offering another port if the chosen one is taken. In a
    // terminal we ask interactively (Enter accepts the next free port
    // we probed); non-interactive runs print the suggestion and exit.
    use std::io::IsTerminal as _;
    let interactive = std::io::stdin().is_terminal();
    let listener = loop {
        match TcpListener::bind((bind_host.as_str(), port)) {
            Ok(l) => break l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                let mut suggestion: Option<u16> = None;
                let mut probe = port.saturating_add(1);
                while probe < port.saturating_add(50) && probe < 65535 {
                    if TcpListener::bind((bind_host.as_str(), probe)).is_ok() {
                        suggestion = Some(probe);
                        break;
                    }
                    probe += 1;
                }
                eprintln!(
                    "port {} on {} is already in use (another pocketpress instance or app is running there?).",
                    port, host
                );
                if !interactive {
                    match suggestion {
                        Some(s) => eprintln!("run again with:  pocketpress --port {}", s),
                        None => eprintln!("run again with:  pocketpress --port <free port>"),
                    }
                    std::process::exit(1);
                }
                loop {
                    use std::io::Write as _;
                    match suggestion {
                        Some(s) => print!("\nEnter a new port [{}] (or 'q' to quit): ", s),
                        None => print!("\nEnter a new port (or 'q' to quit): "),
                    }
                    let _ = std::io::stdout().flush();
                    let mut line = String::new();
                    if std::io::stdin().read_line(&mut line).is_err() {
                        std::process::exit(1);
                    }
                    let line = line.trim();
                    if line.eq_ignore_ascii_case("q") || line.eq_ignore_ascii_case("quit") {
                        eprintln!("aborted.");
                        std::process::exit(1);
                    }
                    if line.is_empty() {
                        if let Some(s) = suggestion {
                            port = s;
                            break;
                        }
                        continue;
                    }
                    match line.parse::<u16>() {
                        Ok(p) if p > 0 => {
                            port = p;
                            break;
                        }
                        _ => eprintln!("please enter a number between 1 and 65535, or 'q'"),
                    }
                }
            }
            Err(e) => {
                eprintln!("could not bind {}:{}: {}", host, port, e);
                std::process::exit(1);
            }
        }
    };
    let display_addr = if bind_host.contains(':') {
        format!("[{}]:{}", bind_host, port)
    } else {
        format!("{}:{}", bind_host, port)
    };
    eprintln!("pocketpress listening on http://{}", display_addr);
    eprintln!("data dir: {}", data_path.display());

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let app_clone = Arc::clone(&app);
                std::thread::spawn(move || handle_connection(s, app_clone));
            }
            Err(e) => {
                eprintln!("accept error: {}", e);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: crypto vectors + a few pure helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn pbkdf2_known_vector() {
        // RFC 7914-ish single-iteration vector (same form used widely).
        let out = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32);
        assert_eq!(
            hex_encode(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let out2 = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32);
        assert_eq!(
            hex_encode(&out2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn password_roundtrip() {
        let (hash, salt) = make_password("correct horse");
        assert!(verify_password("correct horse", &hash, &salt));
        assert!(!verify_password("wrong", &hash, &salt));
    }

    #[test]
    fn date_known_values() {
        assert_eq!(format_date(0), "01 January 1970");
        assert!(format_rfc822(0).starts_with("Thu, 01 Jan 1970"));
        assert_eq!(format_date(1_000_000_000), "09 September 2001");
    }

    #[test]
    fn markdown_escapes_raw_html() {
        let html = render_md("Hello <script>alert(1)</script> **bold**", true);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("<strong>bold</strong>"));
    }

    #[test]
    fn markdown_blocks() {
        let html = render_md("# Title\n\n- one\n- two\n\n> quoted\n\n---\n\npara", true);
        assert!(html.contains("<h1>Title</h1>"));
        assert!(html.contains("<li>one</li>"));
        assert!(html.contains("<blockquote><p>quoted</p></blockquote>"));
        assert!(html.contains("<hr>"));
    }

    #[test]
    fn slugify_basics() {
        assert_eq!(slugify("Hello, World!"), "hello-world");
        assert_eq!(slugify("  --Already--slug-- "), "already-slug");
        assert_eq!(slugify(""), "post");
    }
}
