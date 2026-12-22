// SPDX-License-Identifier: Apache-2.0
//! Pure shell grammar parser supporting quotes, pipelines, redirections, and background jobs.

use alloc::{string::String, vec::Vec};
use core::fmt;

/// Output redirection mode for a pipeline stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputRedirect {
    Truncate(String),
    Append(String),
}

/// One command invocation within a pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage {
    pub argv: Vec<String>,
    pub stdin_file: Option<String>,
    pub stdout_file: Option<OutputRedirect>,
}

/// Parsed command line consisting of one or more piped stages and an optional background flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandLine {
    pub stages: Vec<Stage>,
    pub background: bool,
}

/// Syntax errors returned when tokenizing or parsing a shell command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    UnterminatedSingleQuote,
    UnterminatedDoubleQuote,
    EmptyPipelineStage,
    MissingRedirectTarget,
    UnexpectedBackground,
    InvalidRedirectInPipeline,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnterminatedSingleQuote => "unterminated single quote",
            Self::UnterminatedDoubleQuote => "unterminated double quote",
            Self::EmptyPipelineStage => "empty command in pipeline",
            Self::MissingRedirectTarget => "missing redirection target path",
            Self::UnexpectedBackground => "unexpected '&' token",
            Self::InvalidRedirectInPipeline => "redirection conflicts with pipeline",
        };
        f.write_str(message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Pipe,
    RedirectIn,
    RedirectOut,
    RedirectAppend,
    Background,
}

/// Tokenizes and parses one command line. Returns `Ok(None)` for blank input.
pub fn parse(line: &str) -> Result<Option<CommandLine>, ParseError> {
    let tokens = tokenize(line)?;
    if tokens.is_empty() {
        return Ok(None);
    }

    let mut iter = tokens.into_iter().peekable();
    let mut stages = Vec::new();
    let mut background = false;

    loop {
        let mut argv = Vec::new();
        let mut stdin_file = None;
        let mut stdout_file = None;

        while let Some(tok) = iter.peek() {
            match tok {
                Token::Pipe | Token::Background => break,
                Token::Word(_) => {
                    if let Some(Token::Word(word)) = iter.next() {
                        argv.push(word);
                    }
                }
                Token::RedirectIn => {
                    iter.next();
                    let target = next_word(&mut iter)?;
                    stdin_file = Some(target);
                }
                Token::RedirectOut => {
                    iter.next();
                    let target = next_word(&mut iter)?;
                    stdout_file = Some(OutputRedirect::Truncate(target));
                }
                Token::RedirectAppend => {
                    iter.next();
                    let target = next_word(&mut iter)?;
                    stdout_file = Some(OutputRedirect::Append(target));
                }
            }
        }

        if argv.is_empty() {
            return match iter.peek() {
                Some(Token::Background) => Err(ParseError::UnexpectedBackground),
                _ => Err(ParseError::EmptyPipelineStage),
            };
        }

        stages.push(Stage {
            argv,
            stdin_file,
            stdout_file,
        });

        match iter.next() {
            None => break,
            Some(Token::Pipe) => {
                if iter.peek().is_none() {
                    return Err(ParseError::EmptyPipelineStage);
                }
            }
            Some(Token::Background) => {
                if iter.peek().is_some() {
                    return Err(ParseError::UnexpectedBackground);
                }
                background = true;
                break;
            }
            Some(_) => unreachable!(),
        }
    }

    let stage_count = stages.len();
    for (idx, stage) in stages.iter().enumerate() {
        if idx > 0 && stage.stdin_file.is_some() {
            return Err(ParseError::InvalidRedirectInPipeline);
        }
        if idx + 1 < stage_count && stage.stdout_file.is_some() {
            return Err(ParseError::InvalidRedirectInPipeline);
        }
    }

    Ok(Some(CommandLine { stages, background }))
}

fn next_word(iter: &mut impl Iterator<Item = Token>) -> Result<String, ParseError> {
    match iter.next() {
        Some(Token::Word(word)) if !word.is_empty() => Ok(word),
        _ => Err(ParseError::MissingRedirectTarget),
    }
}

fn tokenize(line: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        match ch {
            '|' => {
                chars.next();
                tokens.push(Token::Pipe);
            }
            '&' => {
                chars.next();
                tokens.push(Token::Background);
            }
            '<' => {
                chars.next();
                tokens.push(Token::RedirectIn);
            }
            '>' => {
                chars.next();
                if chars.peek() == Some(&'>') {
                    chars.next();
                    tokens.push(Token::RedirectAppend);
                } else {
                    tokens.push(Token::RedirectOut);
                }
            }
            _ => {
                let word = read_word(&mut chars)?;
                tokens.push(Token::Word(word));
            }
        }
    }

    Ok(tokens)
}

fn read_word(chars: &mut core::iter::Peekable<core::str::Chars<'_>>) -> Result<String, ParseError> {
    let mut word = String::new();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() || matches!(ch, '|' | '&' | '<' | '>') {
            break;
        }
        match ch {
            '\'' => {
                chars.next();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    word.push(c);
                }
                if !closed {
                    return Err(ParseError::UnterminatedSingleQuote);
                }
            }
            '"' => {
                chars.next();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\\' {
                        if let Some(&escaped) = chars.peek()
                            && matches!(escaped, '"' | '\\')
                        {
                            chars.next();
                            word.push(escaped);
                            continue;
                        }
                        word.push('\\');
                    } else {
                        word.push(c);
                    }
                }
                if !closed {
                    return Err(ParseError::UnterminatedDoubleQuote);
                }
            }
            _ => {
                chars.next();
                word.push(ch);
            }
        }
    }
    Ok(word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn parses_empty_simple_and_quoted_commands() {
        assert_eq!(parse(""), Ok(None));
        assert_eq!(parse("   \t\r\n "), Ok(None));

        let cmd = parse(r#"echo "hello world" 'a | b > c'"#).unwrap().unwrap();
        assert!(!cmd.background);
        assert_eq!(cmd.stages.len(), 1);
        assert_eq!(
            cmd.stages[0].argv,
            vec![s("echo"), s("hello world"), s("a | b > c")]
        );

        let escaped = parse(r#"echo "quote:\" slash:\\""#).unwrap().unwrap();
        assert_eq!(
            escaped.stages[0].argv,
            vec![s("echo"), s("quote:\" slash:\\")]
        );
    }

    #[test]
    fn parses_pipelines_redirections_and_background_suffix() {
        let piped = parse("cat /work/notes.txt | grep beta | wc")
            .unwrap()
            .unwrap();
        assert!(!piped.background);
        assert_eq!(piped.stages.len(), 3);
        assert_eq!(piped.stages[0].argv, vec![s("cat"), s("/work/notes.txt")]);
        assert_eq!(piped.stages[1].argv, vec![s("grep"), s("beta")]);
        assert_eq!(piped.stages[2].argv, vec![s("wc")]);

        let redir = parse("sort < /in.txt | head 5 >> /out.txt")
            .unwrap()
            .unwrap();
        assert_eq!(redir.stages[0].stdin_file, Some(s("/in.txt")));
        assert_eq!(redir.stages[0].stdout_file, None);
        assert_eq!(
            redir.stages[1].stdout_file,
            Some(OutputRedirect::Append(s("/out.txt")))
        );

        let trunc = parse("echo alpha>/work/notes.txt").unwrap().unwrap();
        assert_eq!(trunc.stages[0].argv, vec![s("echo"), s("alpha")]);
        assert_eq!(
            trunc.stages[0].stdout_file,
            Some(OutputRedirect::Truncate(s("/work/notes.txt")))
        );

        let bg = parse("exec /bin/disk-probe.elf arg1 &").unwrap().unwrap();
        assert!(bg.background);
        assert_eq!(
            bg.stages[0].argv,
            vec![s("exec"), s("/bin/disk-probe.elf"), s("arg1")]
        );
    }

    #[test]
    fn reports_quote_pipeline_redirect_and_background_errors() {
        assert_eq!(
            parse("echo 'unterminated"),
            Err(ParseError::UnterminatedSingleQuote)
        );
        assert_eq!(
            parse("echo \"unterminated"),
            Err(ParseError::UnterminatedDoubleQuote)
        );
        assert_eq!(parse("| ls"), Err(ParseError::EmptyPipelineStage));
        assert_eq!(parse("ls |"), Err(ParseError::EmptyPipelineStage));
        assert_eq!(parse("ls | | wc"), Err(ParseError::EmptyPipelineStage));
        assert_eq!(parse("> /tmp/a"), Err(ParseError::EmptyPipelineStage));
        assert_eq!(parse("echo hi >"), Err(ParseError::MissingRedirectTarget));
        assert_eq!(
            parse("echo hi >> | wc"),
            Err(ParseError::MissingRedirectTarget)
        );
        assert_eq!(parse("cat <"), Err(ParseError::MissingRedirectTarget));
        assert_eq!(parse("&"), Err(ParseError::UnexpectedBackground));
        assert_eq!(
            parse("echo a & echo b"),
            Err(ParseError::UnexpectedBackground)
        );
        assert_eq!(
            parse("echo a > /x | wc"),
            Err(ParseError::InvalidRedirectInPipeline)
        );
        assert_eq!(
            parse("echo a | wc < /x"),
            Err(ParseError::InvalidRedirectInPipeline)
        );
    }
}
