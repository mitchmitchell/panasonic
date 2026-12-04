//! The walk of an error's sources, for this crate's unit tests.
//!
//! In this crate a cause is said once when an error's sources are walked: either in the
//! sentence of the error that holds it, or as its `source()`, never both. The tests that
//! hold that for one error type all walk with [`chain_walk`], so they agree on what a
//! reporter that walks does.

use std::error::Error;

/// What a reporter that walks the sources of `error` would say: the error, then each
/// source under it in turn, with `": "` between them.
pub(crate) fn chain_walk(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |&said| said.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

mod tests {
    use super::chain_walk;
    use std::error::Error;
    use std::fmt;

    /// An error that says its first field and has its second, if any, as its source.
    #[derive(Debug)]
    struct Said(&'static str, Option<Box<Said>>);

    impl Said {
        fn alone(says: &'static str) -> Self {
            Self(says, None)
        }

        fn over(says: &'static str, under: Self) -> Self {
            Self(says, Some(Box::new(under)))
        }
    }

    impl fmt::Display for Said {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for Said {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.1
                .as_deref()
                .map(|under| under as &(dyn Error + 'static))
        }
    }

    #[test]
    fn an_error_with_no_source_is_walked_as_what_it_says() {
        assert_eq!(chain_walk(&Said::alone("outer")), "outer");
    }

    #[test]
    fn a_walk_says_every_layer_once_from_the_outermost_to_the_innermost() {
        let two = Said::over("outer", Said::alone("inner"));
        assert_eq!(chain_walk(&two), "outer: inner");

        let three = Said::over("outer", Said::over("middle", Said::alone("inner")));
        assert_eq!(chain_walk(&three), "outer: middle: inner");

        let four = Said::over(
            "outer",
            Said::over("second", Said::over("third", Said::alone("inner"))),
        );
        assert_eq!(chain_walk(&four), "outer: second: third: inner");
    }
}
