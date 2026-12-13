#[cfg(target_arch = "x86_64")]
use super::sys::{Call, Function};

/// What a service did with a call an entry handed it.
#[derive(Debug)]
pub(crate) enum Outcome<T, E> {
    /// The entry calls Windows with the original arguments.
    PassThrough,
    Done(T),
    Fail(E),
}

impl<T, E> Outcome<T, E> {
    pub(crate) fn map<U>(self, convert: impl FnOnce(T) -> U) -> Outcome<U, E> {
        match self {
            Self::PassThrough => Outcome::PassThrough,
            Self::Done(value) => Outcome::Done(convert(value)),
            Self::Fail(error) => Outcome::Fail(error),
        }
    }

    pub(crate) fn map_fail<F>(self, convert: impl FnOnce(E) -> F) -> Outcome<T, F> {
        match self {
            Self::PassThrough => Outcome::PassThrough,
            Self::Done(value) => Outcome::Done(value),
            Self::Fail(error) => Outcome::Fail(convert(error)),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn answer<F: Function<Output = T, Error = E>>(self, call: Call<F>) -> T {
        match self {
            Self::PassThrough => call.pass(),
            Self::Done(value) => call.done(value),
            Self::Fail(error) => call.fail(error),
        }
    }
}

impl<T, E> From<Result<T, E>> for Outcome<T, E> {
    fn from(result: Result<T, E>) -> Self {
        match result {
            Ok(value) => Self::Done(value),
            Err(error) => Self::Fail(error),
        }
    }
}
