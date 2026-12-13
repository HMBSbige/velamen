//! The language a resource lookup takes with the facts `LanguageFallback` reads from the asking
//! thread, against the language Windows takes for the same file loaded as a data file.

#![cfg(windows)]

#[cfg(test)]
mod choices;
