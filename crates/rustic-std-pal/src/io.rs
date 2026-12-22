// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::io` adapter over `rustic_std::io`.

pub use rustic_std::io::{Cursor, Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
