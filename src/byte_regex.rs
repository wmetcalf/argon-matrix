//! Byte-oriented regex execution for standalone C matcher handles.

use crate::matcher::{build_linear, build_pcre, RegexEngine, REGEX_BACKTRACK_LIMIT};
use crate::Pcre2Config;

pub(crate) enum ByteRegexEngine {
    Linear,
    Re2,
    Pcre,
    Fancy,
}

pub(crate) enum ByteRegex {
    Native(RegexEngine),
    Fancy(fancy_regex::Regex),
    #[cfg(all(feature = "re2", not(target_family = "wasm")))]
    Re2(crate::re2_backend::Re2),
}

impl ByteRegex {
    pub(crate) fn new(
        pattern: &str,
        engine: ByteRegexEngine,
        config: Pcre2Config,
    ) -> Result<Self, String> {
        match engine {
            ByteRegexEngine::Linear => build_linear(&format!("(?-u){pattern}")).map(Self::Native),
            ByteRegexEngine::Pcre => build_pcre(pattern, config).map(Self::Native),
            ByteRegexEngine::Fancy => {
                let mut builder = fancy_regex::RegexBuilder::new(pattern);
                builder.backtrack_limit(REGEX_BACKTRACK_LIMIT);
                builder.bytes_mode(fancy_regex::BytesMode::Ascii);
                builder
                    .build()
                    .map(Self::Fancy)
                    .map_err(|error| error.to_string())
            }
            ByteRegexEngine::Re2 => {
                #[cfg(all(feature = "re2", not(target_family = "wasm")))]
                return crate::re2_backend::Re2::new(pattern).map(Self::Re2);
                #[cfg(not(all(feature = "re2", not(target_family = "wasm"))))]
                Err("RE2 requires the re2 Cargo feature on a native target".into())
            }
        }
    }

    pub(crate) fn find_at(
        &self,
        bytes: &[u8],
        start: usize,
    ) -> Result<Option<(usize, usize)>, String> {
        if start > bytes.len() {
            return Err("regex start exceeds buffer length".into());
        }
        match self {
            Self::Native(RegexEngine::Linear(re)) => {
                Ok(re.find_at(bytes, start).map(|m| (m.start(), m.end())))
            }
            #[cfg(not(no_pcre2))]
            Self::Native(RegexEngine::Pcre(re)) => re
                .find_at(bytes, start)
                .map(|found| found.map(|m| (m.start(), m.end())))
                .map_err(|error| error.to_string()),
            Self::Native(RegexEngine::Fancy(_)) => {
                unreachable!("the standalone byte matcher builds fancy separately")
            }
            Self::Fancy(re) => re
                .find_from_pos(bytes, start)
                .map(|found| found.map(|m| (m.start(), m.end())))
                .map_err(|error| error.to_string()),
            #[cfg(all(feature = "re2", not(target_family = "wasm")))]
            Self::Re2(re) => re.find_at(bytes, start),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_offsets_respect_the_start_and_the_original_buffer() {
        let engines = [
            ByteRegexEngine::Linear,
            ByteRegexEngine::Fancy,
            #[cfg(not(no_pcre2))]
            ByteRegexEngine::Pcre,
            #[cfg(all(feature = "re2", not(target_family = "wasm")))]
            ByteRegexEngine::Re2,
        ];
        for engine in engines {
            let re = ByteRegex::new(r"ab\xFF", engine, Pcre2Config::default()).unwrap();
            assert_eq!(re.find_at(b"ab\xff-ab\xff", 1).unwrap(), Some((4, 7)));
            assert_eq!(re.find_at(b"ab\xff-ab\xff", 5).unwrap(), None);
            assert!(re.find_at(b"ab\xff", 4).is_err());
        }
    }

    #[cfg(all(feature = "re2", not(target_family = "wasm")))]
    #[test]
    fn re2_handles_empty_buffers_and_an_absolute_start_anchor() {
        let end = ByteRegex::new(r"\A\z", ByteRegexEngine::Re2, Pcre2Config::default()).unwrap();
        assert_eq!(end.find_at(b"", 0).unwrap(), Some((0, 0)));
        let anchored =
            ByteRegex::new(r"\Aabc", ByteRegexEngine::Re2, Pcre2Config::default()).unwrap();
        assert_eq!(anchored.find_at(b"abcabc", 1).unwrap(), None);
    }
}
