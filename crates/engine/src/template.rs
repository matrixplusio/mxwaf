//! Text with `%{…}` macros, split once at load time.

use crate::variables::Variable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Piece {
    Literal(Vec<u8>),
    /// A variable; `key` selects one member of a collection.
    Variable {
        var: Variable,
        key: Option<String>,
    },
    RuleId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// Splits `text` into literals and macros.
    ///
    /// A macro naming a variable the engine does not have is an error rather
    /// than an empty string. A `TX` member that no rule ever sets is not
    /// caught here: it expands to nothing at run time.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut pieces = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("%{") {
            if start > 0 {
                pieces.push(Piece::Literal(rest.as_bytes()[..start].to_vec()));
            }
            let after = &rest[start + 2..];
            let end = after
                .find('}')
                .ok_or_else(|| format!("unterminated macro in `{text}`"))?;
            pieces.push(macro_piece(&after[..end])?);
            rest = &after[end + 1..];
        }
        if !rest.is_empty() {
            pieces.push(Piece::Literal(rest.as_bytes().to_vec()));
        }
        Ok(Self { pieces })
    }

    pub(crate) fn literal(text: &str) -> Self {
        Self {
            pieces: vec![Piece::Literal(text.as_bytes().to_vec())],
        }
    }

    pub(crate) fn pieces(&self) -> &[Piece] {
        &self.pieces
    }
}

fn macro_piece(body: &str) -> Result<Piece, String> {
    let unsupported = || format!("macro `%{{{body}}}` is not implemented");
    let (name, key) = match body.find(['.', ':']) {
        Some(split) => (&body[..split], Some(&body[split + 1..])),
        None => (body, None),
    };
    if name.eq_ignore_ascii_case("rule") {
        return match key {
            Some(field) if field.eq_ignore_ascii_case("id") => Ok(Piece::RuleId),
            _ => Err(unsupported()),
        };
    }
    let var = Variable::from_name(name).ok_or_else(unsupported)?;
    match (var.is_collection(), key) {
        (true, Some(key)) if !key.is_empty() => Ok(Piece::Variable {
            var,
            key: Some(key.to_ascii_lowercase()),
        }),
        (false, None) => Ok(Piece::Variable { var, key: None }),
        _ => Err(unsupported()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_literals_and_macros() {
        let template =
            Template::parse("score %{TX.Anomaly_Score} at %{matched_var_name}!").unwrap();
        assert_eq!(
            template.pieces(),
            [
                Piece::Literal(b"score ".to_vec()),
                Piece::Variable {
                    var: Variable::Tx,
                    key: Some("anomaly_score".into())
                },
                Piece::Literal(b" at ".to_vec()),
                Piece::Variable {
                    var: Variable::MatchedVarName,
                    key: None
                },
                Piece::Literal(b"!".to_vec()),
            ]
        );
        assert_eq!(
            Template::parse("%{rule.id}").unwrap().pieces(),
            [Piece::RuleId]
        );
        assert_eq!(Template::parse("").unwrap().pieces(), []);
        assert_eq!(
            Template::parse("100%").unwrap().pieces(),
            [Piece::Literal(b"100%".to_vec())]
        );
    }

    #[test]
    fn macros_that_cannot_be_expanded_are_errors() {
        for text in [
            "%{tx.x",
            "%{TIME_EPOCH}",
            "%{tx}",
            "%{tx.}",
            "%{request_uri.x}",
            "%{rule.msg}",
            "%{}",
        ] {
            assert!(Template::parse(text).is_err(), "{text}");
        }
    }
}
