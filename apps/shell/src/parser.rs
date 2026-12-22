// SPDX-License-Identifier: Apache-2.0
//! Pure command parser for the v2 serial shell.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Empty,
    Help,
    Echo(&'a str),
    Ps,
    Mem,
    Uptime,
    Exit,
    Unknown(&'a str),
}

pub fn parse(line: &str) -> Command<'_> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Command::Empty;
    }
    let (word, rest) = match trimmed.find(char::is_whitespace) {
        Some(index) => (&trimmed[..index], trimmed[index..].trim_start()),
        None => (trimmed, ""),
    };
    match word {
        "help" if rest.is_empty() => Command::Help,
        "echo" => Command::Echo(rest),
        "ps" if rest.is_empty() => Command::Ps,
        "mem" if rest.is_empty() => Command::Mem,
        "uptime" if rest.is_empty() => Command::Uptime,
        "exit" if rest.is_empty() => Command::Exit,
        _ => Command::Unknown(trimmed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_commands_and_preserves_echo_payload() {
        assert_eq!(parse(""), Command::Empty);
        assert_eq!(parse("   \t\r\n "), Command::Empty);
        assert_eq!(parse("help"), Command::Help);
        assert_eq!(parse("  ps  "), Command::Ps);
        assert_eq!(parse("mem"), Command::Mem);
        assert_eq!(parse("uptime"), Command::Uptime);
        assert_eq!(parse("exit"), Command::Exit);
        assert_eq!(parse("echo"), Command::Echo(""));
        assert_eq!(
            parse("echo   hello-v2 world "),
            Command::Echo("hello-v2 world")
        );
    }

    #[test]
    fn rejects_unknown_commands_and_unexpected_arguments() {
        assert_eq!(parse("bogus"), Command::Unknown("bogus"));
        assert_eq!(parse("ps extra"), Command::Unknown("ps extra"));
        assert_eq!(parse("exit now"), Command::Unknown("exit now"));
        assert_eq!(parse("help me"), Command::Unknown("help me"));
    }
}
