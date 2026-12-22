//! `docs/test-catalog.md` names tests; a renamed or deleted one must not leave a weakness that looks
//! covered (T-344, D-283).

use std::path::PathBuf;

const CATALOG: &str = "docs/test-catalog.md";
const BEHAVIOR: &str = "crates/dstu-core/tests/vectors/api/behavior.json";

const AREAS: [(&str, &str); 12] = [
    ("core", "crates/dstu-core/tests"),
    ("src", "crates/dstu-core/src"),
    ("cli", "crates/uacrypt/tests"),
    ("clisrc", "crates/uacrypt/src"),
    ("capi", "crates/dstu-core-capi/tests"),
    ("py", "bindings/python/tests"),
    ("node", "bindings/nodejs/test"),
    ("go", "bindings/go/dstu"),
    ("java", "bindings/java/src/test/java/ua/dstucrypto/dstucore"),
    ("net", "bindings/dotnet/DstuCore.Tests"),
    ("ruby", "bindings/ruby/spec"),
    ("php", "bindings/php/tests"),
];

/// The `a::b` spans in backticks: a reference to a test, or a mistyped one.
fn references(line: &str) -> impl Iterator<Item = (&str, &str)> {
    line.split('`')
        .skip(1)
        .step_by(2)
        .filter_map(|span| span.split_once("::"))
}

fn is_table_row(line: &str) -> bool {
    line.starts_with("| ") && !line.starts_with("| Weakness |")
}

fn contains_name(text: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        !text[..at].ends_with(is_word) && !text[at + name.len()..].starts_with(is_word)
    })
}

/// Every problem in the catalogue, `read` giving a repo file's text.
fn problems(catalog: &str, read: impl Fn(&str) -> std::io::Result<String>) -> Vec<String> {
    let mut found = Vec::new();
    let mut in_map = false;
    let mut rows = 0;
    for (index, line) in catalog.lines().enumerate() {
        let at = format!("{CATALOG}:{}", index + 1);
        if let Some(title) = line.strip_prefix("## ") {
            in_map = title == "Weakness map";
        }
        if !in_map {
            continue;
        }
        let mut count = 0;
        for (file, test) in references(line) {
            count += 1;
            let path = if file == "api" {
                BEHAVIOR.to_owned()
            } else {
                let Some((area, rest)) = file.split_once('/') else {
                    found.push(format!("{at}: '{file}' has no area"));
                    continue;
                };
                let Some((_, dir)) = AREAS.iter().find(|(name, _)| *name == area) else {
                    found.push(format!("{at}: unknown area '{area}'"));
                    continue;
                };
                format!("{dir}/{rest}")
            };
            match read(&path) {
                Ok(text) if contains_name(&text, test) => {}
                Ok(_) => found.push(format!("{at}: no test '{test}' in {path}")),
                Err(e) => found.push(format!("{at}: couldn't read {path}: {e}")),
            }
        }
        if is_table_row(line) {
            rows += 1;
            if count == 0 && !line.contains("| By type: ") && !line.contains("| Tool: ") {
                found.push(format!("{at}: a weakness with no test, type or tool"));
            }
        }
    }
    if rows == 0 {
        found.push(format!("{CATALOG}: the weakness map has no rows"));
    }
    found
}

pub fn check() -> bool {
    let read = |path: &str| std::fs::read_to_string(PathBuf::from(path));
    let catalog = match read(CATALOG) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("xtask: docs-check: couldn't read {CATALOG}: {e}");
            return false;
        }
    };
    let found = problems(&catalog, read);
    for problem in &found {
        eprintln!("xtask: docs-check: {problem}");
    }
    found.is_empty()
}

#[cfg(test)]
mod tests {
    use super::problems;

    fn run(row: &str) -> Vec<String> {
        problems(&format!("## Weakness map\n\n{row}\n"), |path| {
            if path == "crates/dstu-core/tests/a.rs" {
                Ok("fn a_test_name() {}".to_owned())
            } else {
                Err(std::io::ErrorKind::NotFound.into())
            }
        })
    }

    #[test]
    fn an_existing_test_passes() {
        assert_eq!(run("| W | 1 | `core/a.rs::a_test_name` |"), [""; 0]);
    }

    #[test]
    fn a_missing_or_renamed_test_is_a_problem() {
        for reference in [
            "core/a.rs::a_test",
            "core/a.rs::other",
            "core/b.rs::a_test_name",
            "nowhere/a.rs::a_test_name",
            "a.rs::a_test_name",
        ] {
            assert_eq!(
                run(&format!("| W | 1 | `{reference}` |")).len(),
                1,
                "{reference}"
            );
        }
    }

    #[test]
    fn a_row_needs_a_test_a_type_or_a_tool() {
        assert_eq!(run("| W | 1 | later |").len(), 1);
        assert!(run("| W | 1 | By type: no recursion |").is_empty());
        assert!(run("| W | 1 | Tool: miri |").is_empty());
    }

    #[test]
    fn an_empty_map_is_a_problem() {
        assert_eq!(run("no table").len(), 1);
    }
}
