// SPDX-License-Identifier: MIT OR Apache-2.0

use ratatui::style::Style;
use ratatui::text::Span;

use super::display_width;

// The input is the escaped representation produced by CapturedBytes.
fn escape_boundaries(mut text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut end = 0_usize;
    std::iter::from_fn(move || {
        let size = if text.starts_with("\\\\") {
            2
        } else if text.starts_with("\\x") {
            4
        } else if text.starts_with("\\u{") {
            text.find('}')?.checked_add(1)?
        } else {
            text.chars().next()?.len_utf8()
        };
        text = text.get(size..)?;
        end = end.checked_add(size)?;
        Some(end)
    })
}

pub(super) fn contains_escape(text: &str, escape: &str) -> bool {
    let mut start = 0;
    escape_boundaries(text).any(|end| {
        let found = text.get(start..end) == Some(escape);
        start = end;
        found
    })
}

fn escaped_units<'a>(span: &'a Span<'a>) -> impl Iterator<Item = (&'a str, usize)> + 'a {
    let text = span.content.as_ref();
    let mut escapes = escape_boundaries(text).peekable();
    let (mut start, mut end, mut width) = (0_usize, 0_usize, 0_usize);
    // A grapheme can cross either end of an escape. Allow splits only at
    // byte offsets that are both escape and rendered grapheme boundaries.
    span.styled_graphemes(Style::default())
        .filter_map(move |grapheme| {
            end = end.checked_add(grapheme.symbol.len())?;
            width = width.saturating_add(display_width(grapheme.symbol));
            while escapes.peek().is_some_and(|offset| *offset < end) {
                escapes.next();
            }
            if escapes.peek() != Some(&end) {
                return None;
            }
            let unit = text.get(start..end)?;
            start = end;
            Some((unit, std::mem::take(&mut width)))
        })
}

pub(super) fn widest_unit(text: &str) -> usize {
    escaped_units(&Span::raw(text))
        .map(|(_, width)| width)
        .max()
        .unwrap_or(0)
}

pub(super) fn shorten(text: &str, width: usize) -> String {
    let mut remaining = width.saturating_sub(1);
    let mut prefix = String::new();
    for (unit, unit_width) in escaped_units(&Span::raw(text)) {
        let Some(next) = remaining.checked_sub(unit_width) else {
            break;
        };
        prefix.push_str(unit);
        remaining = next;
    }
    prefix.push('…');
    prefix
}

// Use the full available prefix on each row. Breaking earlier at a separator
// can strand an escape that fits only on the wider first row.
pub(in crate::tui) fn wrap(
    text: &str,
    first_width: usize,
    continuation_width: usize,
    rows: usize,
) -> Vec<String> {
    wrap_units(text, first_width, continuation_width, rows, false)
}

pub(super) fn wrap_list(text: &str, width: usize, continuation_width: usize) -> Vec<String> {
    wrap_units(text, width, continuation_width, usize::MAX, true)
}

fn wrap_units(
    text: &str,
    first_width: usize,
    continuation_width: usize,
    rows: usize,
    preserve_suffix: bool,
) -> Vec<String> {
    let span = Span::raw(text);
    let mut units = escaped_units(&span).peekable();
    let mut output = Vec::new();
    let mut remaining = text;
    for row in 0..rows {
        let width = if row == 0 {
            first_width
        } else {
            continuation_width
        };
        if row.saturating_add(1) == rows {
            // Ratatui renders one grapheme at a time. Whole-string widths
            // can undercount ligatures and let it clip the last escape.
            let fits = units
                .try_fold(width, |room, (_, unit_width)| room.checked_sub(unit_width))
                .is_some();
            output.push(if fits {
                remaining.to_owned()
            } else if width == 0 {
                String::new()
            } else {
                shorten(remaining, width)
            });
            break;
        }
        let mut room = width;
        let mut bytes = 0_usize;
        while let Some(&(unit, unit_width)) = units.peek() {
            let Some(left) = room.checked_sub(unit_width) else {
                break;
            };
            room = left;
            bytes = bytes.saturating_add(unit.len());
            units.next();
        }
        if units.peek().is_none() {
            output.push(remaining.to_owned());
            break;
        }
        if bytes == 0 && (row != 0 || width >= continuation_width) {
            output.push(if width == 0 {
                String::new()
            } else {
                "…".to_owned()
            });
            // Whole list rows may have independent fields after the unfit
            // escape. Omit only the indivisible unit and keep rendering.
            if !preserve_suffix || width == 0 {
                break;
            }
            let Some((unit, _)) = units.next() else {
                break;
            };
            remaining = remaining.get(unit.len()..).unwrap_or_default();
            if remaining.is_empty() {
                break;
            }
        } else {
            let (prefix, rest) = remaining.split_at_checked(bytes).unwrap_or((remaining, ""));
            output.push(prefix.to_owned());
            remaining = rest;
        }
    }
    output
}
