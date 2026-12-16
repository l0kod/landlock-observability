// SPDX-License-Identifier: MIT OR Apache-2.0

use landlock_observability::event::{
    BlockerType, CapturedBytes, CapturedBytesOrigin, FilesystemAccess, FilesystemBlockers,
    KernelTimestamp, NetworkAccess, ScopeAccess,
};
use ratatui::text::Span;

mod escaped;

pub(super) fn escape<K: CapturedBytesOrigin>(value: &CapturedBytes<K>) -> String {
    value.to_string()
}

fn access<'a>(names: impl Iterator<Item = &'a str>, unknown: u64) -> String {
    let mut parts = names.map(str::to_owned).collect::<Vec<_>>();
    if unknown != 0 {
        parts.push(format!("0x{unknown:x}"));
    }
    if parts.is_empty() {
        "0x0".to_owned()
    } else {
        parts.join(", ")
    }
}

pub(super) fn filesystem_rights(value: FilesystemAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn network_rights(value: NetworkAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn scope_rights(value: ScopeAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn filesystem(value: FilesystemAccess) -> String {
    format!("FS: {}", filesystem_rights(value))
}

pub(super) fn network(value: NetworkAccess) -> String {
    format!("Net: {}", network_rights(value))
}

pub(super) fn filesystem_blocker(blockers: FilesystemBlockers) -> String {
    match blockers {
        FilesystemBlockers::Access(access) => filesystem(access),
        FilesystemBlockers::ChangeTopology => "FS: change_topology".to_owned(),
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } if request_type == BlockerType::FS_CHANGE_TOPOLOGY => {
            format!("FS: change_topology, access=0x{:x}", access.bits())
        }
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } => format!(
            "FS: request_type=0x{:x}, access=0x{:x}",
            request_type.raw(),
            access.bits()
        ),
        _ => "FS: unknown".to_owned(),
    }
}

pub(super) fn network_blocker(blockers_type: BlockerType, access: NetworkAccess) -> String {
    if blockers_type == BlockerType::NET_ACCESS {
        network(access)
    } else {
        format!(
            "Net: request_type=0x{:x}, access=0x{:x}",
            blockers_type.raw(),
            access.bits()
        )
    }
}

pub(super) fn scope(value: ScopeAccess) -> String {
    format!("Scope: {}", scope_rights(value))
}

pub(super) fn timestamp(value: Option<KernelTimestamp>) -> String {
    value.map_or_else(|| "?".to_owned(), |v| format!("{}ns", v.as_nanoseconds()))
}

pub(super) fn display_width(text: &str) -> usize {
    Span::raw(text).width()
}

fn contains_escaped_ellipsis(text: &str) -> bool {
    const ELLIPSIS_ESCAPE: &str = r"\u{2026}";
    text.contains(ELLIPSIS_ESCAPE) && escaped::contains_escape(text, ELLIPSIS_ESCAPE)
}

pub(super) fn continuation_indent(text: &str, width: usize, indent: usize) -> usize {
    if contains_escaped_ellipsis(text) {
        // Indentation must not crowd out an escape that fits in the pane.
        indent.min(width.saturating_sub(escaped::widest_unit(text)))
    } else {
        indent
    }
}

pub(super) fn wrap_list(text: &str, width: usize, continuation_width: usize) -> Vec<String> {
    if contains_escaped_ellipsis(text) {
        return escaped::wrap_list(text, width, continuation_width);
    }
    wrap(text, width, continuation_width)
}

pub(super) fn wrap(text: &str, first_width: usize, continuation_width: usize) -> Vec<String> {
    if contains_escaped_ellipsis(text) {
        return escaped::wrap(text, first_width, continuation_width, usize::MAX);
    }
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut remaining = text;
    let mut width = first_width.max(1);
    let mut output = Vec::new();
    while display_width(remaining) > width {
        let mut used_width = 0_usize;
        let mut byte_limit = 0_usize;
        for (index, character) in remaining.char_indices() {
            let mut encoded = [0; 4];
            let character_width = display_width(character.encode_utf8(&mut encoded));
            let character_end = index
                .saturating_add(character.len_utf8())
                .min(remaining.len());
            if used_width.saturating_add(character_width) > width {
                if byte_limit == 0 {
                    byte_limit = character_end;
                }
                break;
            }
            used_width = used_width.saturating_add(character_width);
            byte_limit = character_end;
        }
        let candidate = remaining.get(..byte_limit).unwrap_or(remaining);
        // These ASCII separators and their ASCII suffixes preserve UTF-8
        // boundaries; checked slicing keeps future separator changes total.
        let split = candidate
            .rfind(", ")
            .and_then(|index| index.checked_add(2))
            .or_else(|| candidate.rfind('/').and_then(|index| index.checked_add(1)))
            .or_else(|| candidate.rfind(' ').and_then(|index| index.checked_add(1)))
            .filter(|index| *index != 0)
            .unwrap_or(byte_limit);
        let (current, rest) = remaining.split_at_checked(split).unwrap_or((remaining, ""));
        output.push(current.to_owned());
        remaining = rest;
        width = continuation_width.max(1);
    }
    output.push(remaining.to_owned());
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use landlock_observability::event::CapturedPath;

    #[test]
    fn access_rights_support_prefixed_denials_and_unprefixed_fields() {
        let fs_access = FilesystemAccess::from_bits((1 << 2) | 0x8000_0000_0000_0000);
        let net_access = NetworkAccess::from_bits((1 << 1) | 0x8000_0000_0000_0000);
        let scoped = ScopeAccess::from_bits((1 << 1) | 0x8000_0000_0000_0000);

        assert_eq!(
            filesystem_rights(fs_access),
            "read_file, 0x8000000000000000"
        );
        assert_eq!(
            network_rights(net_access),
            "connect_tcp, 0x8000000000000000"
        );
        assert_eq!(scope_rights(scoped), "signal, 0x8000000000000000");
        assert_eq!(filesystem(fs_access), "FS: read_file, 0x8000000000000000");
        assert_eq!(network(net_access), "Net: connect_tcp, 0x8000000000000000");
        assert_eq!(scope(scoped), "Scope: signal, 0x8000000000000000");
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::FS_CHANGE_TOPOLOGY,
                FilesystemAccess::from_bits(0),
            )),
            "FS: change_topology"
        );
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::FS_CHANGE_TOPOLOGY,
                FilesystemAccess::from_bits(4),
            )),
            "FS: change_topology, access=0x4"
        );
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::from_raw(0xfeed),
                fs_access,
            )),
            "FS: request_type=0xfeed, access=0x8000000000000004"
        );
        assert_eq!(
            network_blocker(BlockerType::from_raw(0xbeef), net_access),
            "Net: request_type=0xbeef, access=0x8000000000000002"
        );
    }

    #[test]
    fn escaping_blocks_terminal_control_and_marks_omission() {
        let value = landlock_observability::event::CapturedCommand::new(
            b"a b,\\\n\x1b\xff".to_vec(),
            false,
        )
        .unwrap();
        assert_eq!(escape(&value), "a b,\\\\\\u{a}\\u{1b}\\xff");

        let omitted =
            landlock_observability::event::CapturedPath::new(vec![b'p'; 256], true).unwrap();
        assert!(escape(&omitted).ends_with('…'));
    }

    #[test]
    fn captured_ellipsis_escape_stays_whole_in_narrow_rendered_rows() {
        use landlock_observability::event::{CapturedAbstractUnixSocketName, CapturedPath};
        use ratatui::{backend::TestBackend, widgets::Paragraph, Terminal};

        let path = CapturedPath::new(b"prefix/\xe2\x80\xa6".to_vec(), false).unwrap();
        let path = escape(&path);
        assert_eq!(wrap(&path, 7, 7), ["prefix/", "…"]);
        let name = CapturedAbstractUnixSocketName::new("…".as_bytes().to_vec(), false).unwrap();
        assert_eq!(wrap(&escape(&name), 8, 8), ["@", r"\u{2026}"]);
        assert!(!escaped::contains_escape(r"\\u{2026}", r"\u{2026}"));
        for (columns, expected) in [(0, ""), (7, "…"), (8, r"\u{2026}"), (9, r"\u{2026}")] {
            assert_eq!(wrap(r"\u{2026}", columns, columns), [expected]);
        }
        // Prepend can join the backslash in the next escape into a grapheme.
        assert_eq!(wrap("\u{0d4e}\\u{2026}", 7, 7), ["…"]);
        assert_eq!(wrap("\u{0d4e}\\u{2026}", 8, 8), ["\u{0d4e}\\u{2026}"]);

        let detail =
            escape(&CapturedPath::new("/abcdefghij…/café".as_bytes().to_vec(), false).unwrap());
        let indent = continuation_indent(&detail, 19, 12);
        assert_eq!(indent, 11);
        assert_eq!(
            wrap(&detail, 11, 19 - indent),
            ["/abcdefghij", r"\u{2026}", "/café"]
        );
        assert_eq!(continuation_indent("ordinary Unicode: café", 19, 12), 12);

        let rows = wrap(&path, 8, 8);
        let mut terminal = Terminal::new(TestBackend::new(8, 2)).unwrap();
        terminal
            .draw(|frame| {
                frame.render_widget(
                    Paragraph::new(
                        rows.into_iter()
                            .map(ratatui::text::Line::from)
                            .collect::<Vec<_>>(),
                    ),
                    frame.area(),
                )
            })
            .unwrap();
        let row = |y| {
            (0..8)
                .map(|x| terminal.backend().buffer().cell((x, y)).unwrap().symbol())
                .collect::<String>()
        };
        assert_eq!(row(0).trim_end(), "prefix/");
        assert_eq!(row(1), r"\u{2026}");
    }

    fn render_rows(width: u16, rows: Vec<String>) -> Vec<Vec<String>> {
        use ratatui::backend::TestBackend;
        use ratatui::text::Line;
        use ratatui::widgets::Paragraph;
        use ratatui::Terminal;

        let height = u16::try_from(rows.len()).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let lines = rows.into_iter().map(Line::from).collect::<Vec<_>>();
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(lines), frame.area()))
            .unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| {
                (0..width)
                    .map(|x| buffer.cell((x, y)).unwrap().symbol().to_owned())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn last_escaped_row_uses_the_rendered_width() {
        use super::escaped::wrap as wrap_escaped;

        let captured = CapturedPath::new("لا…".as_bytes().to_vec(), false).unwrap();
        let escaped = escape(&captured);
        assert_eq!(
            render_rows(9, wrap_escaped(&escaped, 9, 9, 1)),
            [["ل", "ا", "…", " ", " ", " ", " ", " ", " "],]
        );
        assert_eq!(
            render_rows(10, wrap_escaped(&escaped, 10, 10, 1)),
            [["ل", "ا", "\\", "u", "{", "2", "0", "2", "6", "}"],]
        );
    }

    #[test]
    fn wrapping_prefers_semantic_boundaries_and_is_utf8_safe() {
        assert_eq!(
            wrap("read_file, write_file", 12, 10),
            ["read_file, ", "write_file"]
        );
        assert_eq!(wrap("/long/path/name", 10, 8), ["/long/", "path/", "name"]);
        assert_eq!(wrap("éééé", 2, 2), ["éé", "éé"]);
        assert_eq!(wrap("界界", 2, 2), ["界", "界"]);
        assert_eq!(wrap("界x", 1, 1), ["界", "x"]);
        assert_eq!(wrap("🔕x", 2, 2), ["🔕", "x"]);
        assert_eq!(wrap("🔔x", 2, 2), ["🔔", "x"]);
        assert_eq!(wrap("abcdef", 3, 2), ["abc", "de", "f"]);
    }
}
