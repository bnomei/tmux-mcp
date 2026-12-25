#![cfg_attr(target_os = "linux", allow(dead_code, unused_imports))]

//! Check that byte cursors preserve match order and UTF-8 boundaries across
//! search pages. Synthetic cases cover in-memory text and, on Unix, stubbed
//! tmux buffers. Only the non-Linux probe workflows need the optional corpus.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rstest::fixture;
use rstest::rstest;

use tmux_mcp_rs::tmux::{search_text, subsearch_text, SearchOptions, SubsearchOptions};
use tmux_mcp_rs::types::SearchMode;

#[cfg(unix)]
#[path = "../src/test_support.rs"]
mod test_support;

const FIXTURE_PATH: &str = "tests/fixtures/old-man-and-the-sea.txt";

/// The copyrighted corpus stays out of Git. Dependent tests skip if the local
/// file is missing, unreadable or invalid UTF-8.
fn load_fixture() -> Option<String> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_PATH);
    fs::read_to_string(fixture).ok()
}

#[cfg(not(target_os = "linux"))]
#[fixture]
fn oms_text() -> Option<String> {
    load_fixture()
}

#[cfg(target_os = "linux")]
#[test]
fn search_tests_skipped_on_linux() {
    eprintln!("skipping search fixture tests on linux");
}

#[cfg(not(target_os = "linux"))]
#[rstest]
fn literal_probe_then_subsearch(oms_text: Option<String>) {
    let Some(oms_text) = oms_text else {
        eprintln!("skipping: fixture {FIXTURE_PATH} not present");
        return;
    };
    let result = search_text(
        "fixture",
        &oms_text,
        "DiMaggio",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(40),
            max_matches: Some(50),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("literal search");

    assert!(result.total_matches >= 1);
    let first = &result.matches[0];
    assert!(first.offset_bytes < oms_text.len() as u64);
    assert!(first.snippet.contains("DiMaggio"));

    let sub = subsearch_text(
        "fixture",
        &oms_text,
        first.offset_bytes,
        first.match_len,
        "baseball",
        SearchMode::Literal,
        SubsearchOptions {
            context_bytes: 900,
            max_matches: Some(50),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("subsearch literal");

    assert!(sub.total_matches >= 1);
    assert!(sub.matches.iter().any(|m| m.snippet.contains("baseball")));
}

#[cfg(not(target_os = "linux"))]
#[rstest]
fn regex_probe_then_refine(oms_text: Option<String>) {
    let Some(oms_text) = oms_text else {
        eprintln!("skipping: fixture {FIXTURE_PATH} not present");
        return;
    };
    let result = search_text(
        "fixture",
        &oms_text,
        r#"\"[^\"]+\""#,
        SearchMode::Regex,
        SearchOptions {
            context_bytes: Some(10),
            max_matches: Some(1000),
            max_scan_bytes: Some(oms_text.len() as u64),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("regex search");

    assert!(result.total_matches >= 10);
    let first = &result.matches[0];

    let refine = subsearch_text(
        "fixture",
        &oms_text,
        first.offset_bytes,
        first.match_len,
        r#"(the boy said|the old man said)"#,
        SearchMode::Regex,
        SubsearchOptions {
            context_bytes: 600,
            max_matches: Some(20),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("regex refine");

    assert!(refine.total_matches >= 1);
}

#[cfg(not(target_os = "linux"))]
#[rstest]
#[case("old man")]
#[case("the boy")]
fn literal_multiword_queries(oms_text: Option<String>, #[case] query: &str) {
    let Some(oms_text) = oms_text else {
        eprintln!("skipping: fixture {FIXTURE_PATH} not present");
        return;
    };
    let result = search_text(
        "fixture",
        &oms_text,
        query,
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(20),
            max_matches: Some(50),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("multiword search");

    assert!(result.total_matches >= 1);
    assert!(result.matches.iter().any(|m| m.snippet.contains(query)));
}

#[cfg(all(not(target_os = "linux"), feature = "fuzzy"))]
#[rstest]
fn fuzzy_probe_then_confirm(oms_text: Option<String>) {
    let Some(oms_text) = oms_text else {
        eprintln!("skipping: fixture {FIXTURE_PATH} not present");
        return;
    };
    let result = search_text(
        "fixture",
        &oms_text,
        "dimagio",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(40),
            max_matches: Some(50),
            max_scan_bytes: Some(oms_text.len() as u64),
            include_similarity: false,
            fuzzy_match: true,
            similarity_threshold: Some(0.85),
            resume_from_offset: None,
        },
    )
    .expect("fuzzy search");

    assert!(result.total_matches >= 1);
    let first = &result.matches[0];
    assert!(first.snippet.contains("DiMaggio"));
}

#[cfg(not(target_os = "linux"))]
#[rstest]
fn snippet_generation_is_bounded() {
    let text = "hello world";
    let result = search_text(
        "fixture",
        text,
        "world",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(2),
            max_matches: Some(10),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("snippet search");

    let m = &result.matches[0];
    assert!(m.snippet.contains("world"));
    assert!(m.snippet.len() <= "world".len() + 4);
}

#[cfg(not(target_os = "linux"))]
#[rstest]
fn snippet_respects_scan_window() {
    let text = "prefix alpha beta suffix";
    let result = search_text(
        "fixture",
        text,
        "beta",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(10),
            max_matches: Some(5),
            max_scan_bytes: Some(17),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("scan-window search");

    let m = &result.matches[0];
    assert_eq!(m.context_start, 3);
    assert!(m.context_end <= 17);
    assert_eq!(&m.snippet, "fix alpha beta");
    assert!(m.snippet.contains("beta"));
}

#[cfg(not(target_os = "linux"))]
#[rstest]
fn match_id_is_deterministic() {
    let text = "aba";
    let result1 = search_text(
        "fixture",
        text,
        "a",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(1),
            max_matches: Some(10),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("search first");
    let result2 = search_text(
        "fixture",
        text,
        "a",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(1),
            max_matches: Some(10),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("search second");

    assert_eq!(result1.matches[0].match_id, result2.matches[0].match_id);
    assert_ne!(result1.matches[0].match_id, result1.matches[1].match_id);
}

#[test]
fn literal_pages_find_boundary_spanning_matches_once_with_utf8_cursors() {
    let text = "éabneedle--needle--aéneedle";
    let expected: Vec<u64> = text
        .match_indices("needle")
        .map(|(offset, _)| offset as u64)
        .collect();
    for max_scan_bytes in 2..=9 {
        let mut resume: Option<BTreeMap<String, u64>> = None;
        let mut actual = Vec::new();
        let mut final_cursor = None;

        for _ in 0..32 {
            let page = search_text(
                "fixture",
                text,
                "needle",
                SearchMode::Literal,
                SearchOptions {
                    context_bytes: Some(3),
                    max_matches: Some(1),
                    max_scan_bytes: Some(max_scan_bytes),
                    include_similarity: false,
                    fuzzy_match: false,
                    similarity_threshold: None,
                    resume_from_offset: resume,
                },
            )
            .expect("literal page");

            assert!(page.bytes_scanned_total <= max_scan_bytes);
            let cursor = *page
                .resume_from_offset
                .get("fixture")
                .expect("complete cursor metadata");
            assert!(text.is_char_boundary(cursor as usize));
            actual.extend(page.matches.iter().map(|entry| entry.offset_bytes));

            if page.truncated_buffers.is_empty() {
                final_cursor = Some(page.resume_from_offset);
                break;
            }
            assert_eq!(page.truncated_buffers, vec!["fixture"]);
            resume = Some(page.resume_from_offset);
        }

        assert_eq!(actual, expected, "scan budget {max_scan_bytes}");
        let final_cursor = final_cursor.expect("pagination completed");
        assert_eq!(final_cursor.get("fixture"), Some(&(text.len() as u64)));

        let replay = search_text(
            "fixture",
            text,
            "needle",
            SearchMode::Literal,
            SearchOptions {
                context_bytes: Some(3),
                max_matches: Some(1),
                max_scan_bytes: Some(max_scan_bytes),
                include_similarity: false,
                fuzzy_match: false,
                similarity_threshold: None,
                resume_from_offset: Some(final_cursor),
            },
        )
        .expect("replay completed cursor");
        assert!(replay.matches.is_empty());
        assert!(replay.truncated_buffers.is_empty());
    }
}

#[test]
fn literal_pages_preserve_full_scan_non_overlapping_match_semantics() {
    let text = "banana";
    let full = search_text(
        "fixture",
        text,
        "ana",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: Some(text.len() as u64),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("full literal search");

    let first = search_text(
        "fixture",
        text,
        "ana",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: Some(3),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("first literal page");
    assert_eq!(first.matches, full.matches);
    assert_eq!(first.resume_from_offset.get("fixture"), Some(&4));

    let second = search_text(
        "fixture",
        text,
        "ana",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: Some(3),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: Some(first.resume_from_offset),
        },
    )
    .expect("second literal page");
    assert!(second.matches.is_empty());
    assert!(second.truncated_buffers.is_empty());
}

#[test]
fn literal_paging_rejects_non_progressing_or_invalid_utf8_cursors() {
    let too_small = search_text(
        "fixture",
        "éneedle",
        "é",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(1),
            max_scan_bytes: Some(1),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect_err("one byte cannot consume a two-byte scalar");
    assert!(too_small
        .to_string()
        .contains("cannot consume the next UTF-8 character"));

    let invalid_resume = search_text(
        "fixture",
        "éneedle",
        "needle",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(1),
            max_scan_bytes: Some(8),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: Some(BTreeMap::from([("fixture".to_string(), 1)])),
        },
    )
    .expect_err("resume must be a character boundary");
    assert!(invalid_resume
        .to_string()
        .contains("not a UTF-8 character boundary"));
}

#[test]
fn zero_search_budgets_are_rejected_instead_of_returning_stuck_cursors() {
    for (max_matches, max_scan_bytes, expected) in [
        (Some(0), Some(1), "maxMatches"),
        (Some(1), Some(0), "maxScanBytes"),
    ] {
        let error = search_text(
            "fixture",
            "needle",
            "needle",
            SearchMode::Literal,
            SearchOptions {
                context_bytes: Some(0),
                max_matches,
                max_scan_bytes,
                include_similarity: false,
                fuzzy_match: false,
                similarity_threshold: None,
                resume_from_offset: None,
            },
        )
        .expect_err("zero budget must fail");
        assert!(error.to_string().contains(expected));
    }
}

#[test]
fn unbounded_regex_requires_and_uses_a_full_buffer_scan_budget() {
    let text = format!("a{}z", "x".repeat(65_536));
    let default_budget = search_text(
        "fixture",
        &text,
        r"a.*z",
        SearchMode::Regex,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect_err("default budget must not pretend an unbounded regex is pageable");
    let message = default_budget.to_string();
    assert!(message.contains("cannot preserve partial matcher state"));
    assert!(message.contains(&format!("at least {} bytes", text.len())));

    let result = search_text(
        "fixture",
        &text,
        r"a.*z",
        SearchMode::Regex,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: Some(text.len() as u64),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect("full-buffer regex scan");
    assert_eq!(result.bytes_scanned_total, text.len() as u64);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].offset_bytes, 0);
    assert_eq!(result.matches[0].match_len as usize, text.len());
    assert!(result.truncated_buffers.is_empty());
}

#[cfg(feature = "rapidfuzz")]
#[test]
fn fuzzy_search_default_budget_rejects_buffers_that_cannot_be_paged_statelessly() {
    let text = format!("needle\n{}", "short line\n".repeat(7_000));
    let error = search_text(
        "fixture",
        &text,
        "nedle",
        SearchMode::Literal,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: None,
            include_similarity: false,
            fuzzy_match: true,
            similarity_threshold: Some(0.7),
            resume_from_offset: None,
        },
    )
    .expect_err("fuzzy line state requires an explicit full-buffer budget");
    assert!(error
        .to_string()
        .contains("cannot preserve partial matcher state"));
    assert!(error
        .to_string()
        .contains(&format!("at least {} bytes", text.len())));
}

#[test]
fn regex_max_matches_pages_preserve_global_matching_and_do_not_replay() {
    let text = "a1z--a222z--a33333z";
    let options = |resume| SearchOptions {
        context_bytes: Some(0),
        max_matches: Some(1),
        max_scan_bytes: Some(text.len() as u64),
        include_similarity: false,
        fuzzy_match: false,
        similarity_threshold: None,
        resume_from_offset: resume,
    };

    let first = search_text("fixture", text, r"a.*?z", SearchMode::Regex, options(None))
        .expect("first regex result page");
    assert_eq!(first.matches[0].offset_bytes, 0);
    assert_eq!(first.truncated_buffers, vec!["fixture"]);

    let second = search_text(
        "fixture",
        text,
        r"a.*?z",
        SearchMode::Regex,
        options(Some(first.resume_from_offset)),
    )
    .expect("second regex result page");
    assert_eq!(second.matches[0].offset_bytes, 5);

    let third = search_text(
        "fixture",
        text,
        r"a.*?z",
        SearchMode::Regex,
        options(Some(second.resume_from_offset)),
    )
    .expect("third regex result page");
    assert_eq!(third.matches[0].offset_bytes, 12);
    assert!(third.truncated_buffers.is_empty());
    assert_eq!(
        third.resume_from_offset.get("fixture"),
        Some(&(text.len() as u64))
    );

    let replay = search_text(
        "fixture",
        text,
        r"a.*?z",
        SearchMode::Regex,
        options(Some(third.resume_from_offset)),
    )
    .expect("completed regex cursor replay");
    assert!(replay.matches.is_empty());
}

#[test]
fn top_level_regex_rejects_zero_length_hits_that_offsets_cannot_page() {
    let error = search_text(
        "fixture",
        "word",
        r"\b",
        SearchMode::Regex,
        SearchOptions {
            context_bytes: Some(0),
            max_matches: Some(10),
            max_scan_bytes: Some(4),
            include_similarity: false,
            fuzzy_match: false,
            similarity_threshold: None,
            resume_from_offset: None,
        },
    )
    .expect_err("zero-length hits cannot use an offset-only cursor");
    assert!(error.to_string().contains("zero-length match"));
    assert!(error.to_string().contains("without duplicates"));
}

#[test]
fn test_regex_rejects_zero_length_hits_beyond_the_page_cap() {
    let error = search_text(
        "log",
        "a a a ",
        "a|$",
        SearchMode::Regex,
        SearchOptions {
            max_matches: Some(1),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("zero-length match at byte 6"));
}

#[test]
fn test_completed_regex_cursor_does_not_search_an_artificial_empty_slice() {
    let search = |resume_from_offset| {
        search_text(
            "log",
            "hello",
            "^hello|^",
            SearchMode::Regex,
            SearchOptions {
                resume_from_offset,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let first = search(None);
    assert_eq!(first.total_matches, 1);
    let replay = search(Some(first.resume_from_offset));
    assert!(replay.matches.is_empty());
    assert!(replay.truncated_buffers.is_empty());
    assert_eq!(replay.bytes_scanned_total, 0);
}

#[test]
fn test_subsearch_rejects_non_progressing_budgets_and_split_utf8_cursors() {
    for (max_matches, resume_from_offset, expected) in [
        (0, None, "maxMatches"),
        (1, Some(2), "UTF-8 character boundary"),
    ] {
        let error = subsearch_text(
            "log",
            "a🦀x!",
            5,
            1,
            "🦀",
            SearchMode::Literal,
            SubsearchOptions {
                context_bytes: 4,
                max_matches: Some(max_matches),
                include_similarity: false,
                fuzzy_match: false,
                similarity_threshold: None,
                resume_from_offset,
            },
        )
        .expect_err("subsearch must not return a stuck or rewound cursor");
        assert!(error.to_string().contains(expected));
    }
}

#[test]
fn test_subsearch_pages_preserve_regex_context_and_stop_at_the_anchor_window() {
    // One byte on either side of x expands to whole emoji. Resuming at x must
    // not turn it into the start of the window and activate the `^x🌍` branch.
    let text = "prefix🦀x🌍suffix";
    let mut resume_from_offset = None;
    for (offset, len, next) in [(6, 4, Some(10)), (10, 1, Some(15)), (15, 0, None)] {
        let page = subsearch_text(
            "log",
            text,
            10,
            1,
            "🦀|^x🌍|x|$",
            SearchMode::Regex,
            SubsearchOptions {
                context_bytes: 1,
                max_matches: Some(1),
                include_similarity: false,
                fuzzy_match: false,
                similarity_threshold: None,
                resume_from_offset,
            },
        )
        .unwrap();
        assert_eq!(page.matches.len(), 1);
        let hit = &page.matches[0];
        assert_eq!((hit.offset_bytes, hit.match_len), (offset, len));
        assert_eq!(page.truncated_buffers.is_empty(), next.is_none());
        resume_from_offset = page.resume_from_offset.get("log").copied();
        assert_eq!(resume_from_offset, next);
    }
}

#[cfg(feature = "rapidfuzz")]
#[test]
fn test_fuzzy_and_exact_pages_merge_in_order_and_count_late_skipped_lines() {
    let text = format!(
        "helo\nhello hello\nhelo\nhella\nhello\n雪høllo\n{}",
        "-".repeat(4097)
    );
    let mut resume_from_offset = None;
    for offset in [0, 5, 11, 17, 22, 28, 37] {
        let page = search_text(
            "log",
            &text,
            "hello",
            SearchMode::Literal,
            SearchOptions {
                max_matches: Some(1),
                similarity_threshold: Some(0.75),
                resume_from_offset,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(page.matches.len(), 1);
        assert_eq!(page.matches[0].offset_bytes, offset);
        assert_eq!(page.fuzzy_skipped_lines, 1);
        assert_eq!(page.truncated_buffers.is_empty(), offset == 37);
        resume_from_offset = Some(page.resume_from_offset);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_multi_buffer_pages_stop_at_the_captured_length_after_a_buffer_shrinks() {
    use tmux_mcp_rs::tmux::search_buffers;

    let mut stub = test_support::TmuxStub::new();
    stub.remove_var("TMUX_MCP_SSH");
    let text = "éababaaba";
    stub.set_var("TMUX_STUB_SHOW_BUFFER", text);
    // The first buffer shrinks by one byte between list-buffers and show-buffer.
    // Ten distinct buffers exercise the parallel scan when Rayon is enabled.
    let names = ["z", "b", "e", "c", "a", "g", "h", "d", "i", "f"];
    let listing = names
        .iter()
        .map(|name| format!("{name}\t{}\t0", text.len() + usize::from(*name == "z")))
        .collect::<Vec<_>>()
        .join("\n");
    stub.set_var("TMUX_STUB_LIST_BUFFERS", listing);
    let expected: Vec<_> = text
        .match_indices("aba")
        .map(|(offset, _)| offset as u64)
        .collect();
    for threshold in [1, 100] {
        let mut resume = BTreeMap::new();
        let mut actual = BTreeMap::<String, Vec<u64>>::new();
        for _ in 0..=names.len() * expected.len() {
            let expected_bytes = names
                .iter()
                .map(|name| {
                    let start = resume.get(*name).copied().unwrap_or(0);
                    (text.len() as u64 - start).min(4)
                })
                .sum::<u64>();
            let page = search_buffers(
                None,
                "aba",
                SearchMode::Literal,
                Some(0),
                Some(3),
                Some(4),
                false,
                false,
                None,
                Some(resume),
                threshold,
                None,
            )
            .await
            .unwrap();
            assert_eq!(page.buffers, names);
            assert!(page.matches.len() <= 3);
            assert_eq!(page.bytes_scanned_total, expected_bytes);
            for hit in page.matches {
                assert_eq!(hit.snippet, "aba");
                actual.entry(hit.buffer).or_default().push(hit.offset_bytes);
            }
            for name in names {
                let offset = page.resume_from_offset[name] as usize;
                assert!(text.is_char_boundary(offset));
                assert_eq!(
                    page.truncated_buffers.iter().any(|b| b == name),
                    offset < text.len()
                );
            }
            resume = page.resume_from_offset;
            if page.truncated_buffers.is_empty() {
                break;
            }
        }
        for name in names {
            assert_eq!(resume[name], text.len() as u64);
            assert_eq!(actual[name], expected);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_completed_literal_cursors_do_not_reopen_buffers() {
    let mut stub = test_support::TmuxStub::new();
    stub.remove_var("TMUX_MCP_SSH");
    stub.set_var("TMUX_STUB_LIST_BUFFERS", "a\t7\t0\nb\t3\t0");
    stub.set_var("TMUX_STUB_ERROR_CMD", "show-buffer");
    let cursors = BTreeMap::from([("a".to_owned(), 7), ("b".to_owned(), 3)]);
    let replay = tmux_mcp_rs::tmux::search_buffers(
        None,
        "aba",
        SearchMode::Literal,
        None,
        Some(1),
        Some(4),
        false,
        false,
        None,
        Some(cursors.clone()),
        5,
        None,
    )
    .await
    .unwrap();
    assert_eq!(replay.resume_from_offset, cursors);
    assert_eq!(replay.bytes_scanned_total, 0);
    assert!(replay.truncated_buffers.is_empty());
    assert!(replay.matches.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn test_subsearch_buffer_rounds_utf8_edges_like_in_memory_search() {
    let text = "prefix🦀x🌍suffix";
    let mut stub = test_support::TmuxStub::new();
    stub.remove_var("TMUX_MCP_SSH");
    stub.set_var("TMUX_STUB_LIST_BUFFERS", format!("log\t{}\t0", text.len()));
    stub.set_var("TMUX_STUB_SHOW_BUFFER", text);
    for threshold in [1, 100] {
        let page = tmux_mcp_rs::tmux::subsearch_buffer(
            "log",
            10,
            1,
            1,
            None,
            "🦀x🌍",
            SearchMode::Literal,
            Some(1),
            false,
            false,
            None,
            threshold,
            None,
        )
        .await
        .unwrap();
        assert_eq!(page.matches.len(), 1);
        assert_eq!(page.matches[0].offset_bytes, 6);
        assert_eq!(page.matches[0].snippet, "🦀x🌍");
        assert_eq!(page.bytes_scanned_total, 9);
        assert!(page.truncated_buffers.is_empty());
        assert!(page.resume_from_offset.is_empty());
    }
}
