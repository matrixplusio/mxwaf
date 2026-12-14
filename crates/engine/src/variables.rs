//! The variables the engine can supply to a rule.
//!
//! The parser knows every variable name of the language; this table is the
//! subset the engine can actually fill in. A rule that reads anything else is
//! reported when the rule set is loaded and does not run.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Variable {
    Args,
    ArgsCombinedSize,
    ArgsGet,
    ArgsGetNames,
    ArgsNames,
    ArgsPost,
    ArgsPostNames,
    Files,
    FilesCombinedSize,
    FilesNames,
    MatchedVar,
    MatchedVarName,
    MatchedVars,
    MatchedVarsNames,
    MultipartPartHeaders,
    QueryString,
    RemoteAddr,
    ReqbodyProcessor,
    RequestBasename,
    RequestBody,
    RequestBodyLength,
    RequestCookies,
    RequestCookiesNames,
    RequestFilename,
    RequestHeaders,
    RequestHeadersNames,
    RequestLine,
    RequestMethod,
    RequestProtocol,
    RequestUri,
    RequestUriRaw,
    ResponseBody,
    ResponseContentLength,
    ResponseContentType,
    ResponseHeaders,
    ResponseHeadersNames,
    ResponseProtocol,
    ResponseStatus,
    Tx,
    Xml,
}

/// Name, variable, and whether it is a collection (and so takes a selector).
const TABLE: &[(&str, Variable, bool)] = &[
    ("ARGS", Variable::Args, true),
    ("ARGS_COMBINED_SIZE", Variable::ArgsCombinedSize, false),
    ("ARGS_GET", Variable::ArgsGet, true),
    ("ARGS_GET_NAMES", Variable::ArgsGetNames, true),
    ("ARGS_NAMES", Variable::ArgsNames, true),
    ("ARGS_POST", Variable::ArgsPost, true),
    ("ARGS_POST_NAMES", Variable::ArgsPostNames, true),
    ("FILES", Variable::Files, true),
    ("FILES_COMBINED_SIZE", Variable::FilesCombinedSize, false),
    ("FILES_NAMES", Variable::FilesNames, true),
    ("MATCHED_VAR", Variable::MatchedVar, false),
    ("MATCHED_VAR_NAME", Variable::MatchedVarName, false),
    ("MATCHED_VARS", Variable::MatchedVars, true),
    ("MATCHED_VARS_NAMES", Variable::MatchedVarsNames, true),
    (
        "MULTIPART_PART_HEADERS",
        Variable::MultipartPartHeaders,
        true,
    ),
    ("QUERY_STRING", Variable::QueryString, false),
    ("REMOTE_ADDR", Variable::RemoteAddr, false),
    ("REQBODY_PROCESSOR", Variable::ReqbodyProcessor, false),
    ("REQUEST_BASENAME", Variable::RequestBasename, false),
    ("REQUEST_BODY", Variable::RequestBody, false),
    ("REQUEST_BODY_LENGTH", Variable::RequestBodyLength, false),
    ("REQUEST_COOKIES", Variable::RequestCookies, true),
    ("REQUEST_COOKIES_NAMES", Variable::RequestCookiesNames, true),
    ("REQUEST_FILENAME", Variable::RequestFilename, false),
    ("REQUEST_HEADERS", Variable::RequestHeaders, true),
    ("REQUEST_HEADERS_NAMES", Variable::RequestHeadersNames, true),
    ("REQUEST_LINE", Variable::RequestLine, false),
    ("REQUEST_METHOD", Variable::RequestMethod, false),
    ("REQUEST_PROTOCOL", Variable::RequestProtocol, false),
    ("REQUEST_URI", Variable::RequestUri, false),
    ("REQUEST_URI_RAW", Variable::RequestUriRaw, false),
    ("RESPONSE_BODY", Variable::ResponseBody, false),
    (
        "RESPONSE_CONTENT_LENGTH",
        Variable::ResponseContentLength,
        false,
    ),
    (
        "RESPONSE_CONTENT_TYPE",
        Variable::ResponseContentType,
        false,
    ),
    ("RESPONSE_HEADERS", Variable::ResponseHeaders, true),
    (
        "RESPONSE_HEADERS_NAMES",
        Variable::ResponseHeadersNames,
        true,
    ),
    ("RESPONSE_PROTOCOL", Variable::ResponseProtocol, false),
    ("RESPONSE_STATUS", Variable::ResponseStatus, false),
    ("TX", Variable::Tx, true),
    ("XML", Variable::Xml, true),
];

impl Variable {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        TABLE
            .iter()
            .find(|(known, ..)| known.eq_ignore_ascii_case(name))
            .map(|&(_, var, _)| var)
    }

    fn row(self) -> &'static (&'static str, Variable, bool) {
        TABLE
            .iter()
            .find(|(_, var, _)| *var == self)
            .expect("every variable is in the table")
    }

    pub(crate) fn name(self) -> &'static str {
        self.row().0
    }

    pub(crate) fn is_collection(self) -> bool {
        self.row().2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variable_round_trips_through_its_name() {
        for &(name, var, _) in TABLE {
            assert_eq!(Variable::from_name(name), Some(var));
            assert_eq!(Variable::from_name(&name.to_ascii_lowercase()), Some(var));
            assert_eq!(var.name(), name);
        }
        assert_eq!(Variable::from_name("GEO"), None);
        assert!(Variable::Tx.is_collection());
        assert!(!Variable::RequestUri.is_collection());
    }
}
