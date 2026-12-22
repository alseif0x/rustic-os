// SPDX-License-Identifier: Apache-2.0
//! Shared error types for the isolated Stage 1 native browser engine.

use alloc::string::String;
use core::fmt;

/// High-level error returned by URL parsing, image decoding, form submission,
/// or interactive DOM operations in [`crate::engine::WebPage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebError {
    /// Input URL is malformed, empty, or uses an unsupported scheme.
    InvalidUrl(&'static str),
    /// Encoded image header or payload is malformed, unsupported, or truncated.
    InvalidImage(&'static str),
    /// Image dimensions exceed the bounded safety limit.
    ImageTooLarge,
    /// Target DOM node does not exist.
    NodeNotFound,
    /// Target DOM node is not an editable form control.
    NotEditable,
    /// Target DOM node is not associated with a `<form>` element.
    NoForm,
    /// JavaScript execution failed or exceeded its step/call budget.
    Js(String),
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::InvalidImage(msg) => write!(f, "invalid image: {msg}"),
            Self::ImageTooLarge => write!(f, "image dimensions exceed maximum limit"),
            Self::NodeNotFound => write!(f, "DOM node not found"),
            Self::NotEditable => write!(f, "DOM node is not editable"),
            Self::NoForm => write!(f, "no enclosing form element"),
            Self::Js(msg) => write!(f, "JavaScript error: {msg}"),
        }
    }
}

impl core::error::Error for WebError {}
