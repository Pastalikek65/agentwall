enum RootKind {
    Relative,
    PosixAbsolute,
    DriveAbsolute(char),
    DriveRelative(char),
    Unc(String),
}

/// Lexically normalizes a filesystem path for cross-platform policy matching.
///
/// Guarantees:
/// - Converts Windows backslashes (`\`) to POSIX forward slashes (`/`).
/// - Collapses repeated path separators (`//` -> `/`).
/// - Strips Windows extended-length verbatim prefixes (`\\?\C:\...` -> `C:/...` and
///   `\\?\UNC\server\share\...` -> `//server/share/...`) so verbatim paths cannot
///   evade glob/prefix policy matchers.
/// - Preserves Windows drive roots (`C:/...`, uppercasing the ASCII drive letter)
///   and UNC roots (`//server/share/...`).
/// - Resolves `.` and `..` segments lexically, clamping `..` at absolute roots
///   (`/`, `C:/`, `//server/share/`) while preserving leading `..` on relative paths.
/// - Never performs filesystem I/O and never panics on arbitrary UTF-8 input.
pub fn normalize_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let slashed = raw.replace('\\', "/");
    let mut s = slashed.as_str();

    // Unwrap Windows verbatim prefixes (`//?/UNC/...` or `//?/C:/...`).
    let mut force_unc = false;
    if let Some(after_verbatim) = s.strip_prefix("//?/") {
        if let Some(unc_tail) = strip_ascii_prefix_ignore_case(after_verbatim, "unc/") {
            s = unc_tail;
            force_unc = true;
        } else if has_windows_drive_prefix(after_verbatim) {
            s = after_verbatim;
        }
    }

    let (root, rest) = if force_unc {
        parse_unc_root(s).map_or((RootKind::PosixAbsolute, s), |(prefix, tail)| {
            (RootKind::Unc(prefix), tail)
        })
    } else if let Some(after_unc) = s.strip_prefix("//") {
        // Distinguish real UNC (`//server/share...`) from redundant leading slashes (`///etc/passwd`).
        if !after_unc.is_empty() && !after_unc.starts_with('/') {
            parse_unc_root(after_unc)
                .map_or((RootKind::PosixAbsolute, after_unc), |(prefix, tail)| {
                    (RootKind::Unc(prefix), tail)
                })
        } else {
            (RootKind::PosixAbsolute, after_unc)
        }
    } else if has_windows_drive_prefix(s) {
        let drive = s.as_bytes()[0].to_ascii_uppercase() as char;
        let after_colon = &s[2..];
        if let Some(after_slash) = after_colon.strip_prefix('/') {
            (RootKind::DriveAbsolute(drive), after_slash)
        } else {
            (RootKind::DriveRelative(drive), after_colon)
        }
    } else if let Some(after_slash) = s.strip_prefix('/') {
        (RootKind::PosixAbsolute, after_slash)
    } else {
        (RootKind::Relative, s)
    };

    let is_absolute = matches!(
        root,
        RootKind::PosixAbsolute | RootKind::DriveAbsolute(_) | RootKind::Unc(_)
    );

    let mut segments: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if let Some(last) = segments.last() {
                    if *last != ".." {
                        segments.pop();
                    } else if !is_absolute {
                        segments.push("..");
                    }
                } else if !is_absolute {
                    segments.push("..");
                }
            }
            normal => segments.push(normal),
        }
    }

    match root {
        RootKind::PosixAbsolute => {
            if segments.is_empty() {
                "/".to_owned()
            } else {
                format!("/{}", segments.join("/"))
            }
        }
        RootKind::DriveAbsolute(drive) => {
            if segments.is_empty() {
                format!("{drive}:/")
            } else {
                format!("{drive}:/{}", segments.join("/"))
            }
        }
        RootKind::DriveRelative(drive) => {
            if segments.is_empty() {
                format!("{drive}:")
            } else {
                format!("{drive}:{}", segments.join("/"))
            }
        }
        RootKind::Unc(prefix) => {
            if segments.is_empty() {
                prefix
            } else {
                format!("{prefix}/{}", segments.join("/"))
            }
        }
        RootKind::Relative => {
            if segments.is_empty() {
                ".".to_owned()
            } else {
                segments.join("/")
            }
        }
    }
}

/// Normalizes a `file://` URI by lexically normalizing its path component while
/// preserving the `file://` scheme prefix for `resource_uri_globs` matching.
///
/// Non-`file://` URIs are returned trimmed without mutating opaque components.
pub fn normalize_file_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "file://") {
        // Handle `file:///C:/...` and `file:///etc/passwd` cleanly.
        let path_part = if let Some(after_slash) = rest.strip_prefix('/') {
            if has_windows_drive_prefix(after_slash) {
                // `file:///C:/Users/...` -> normalize `C:/Users/...` and keep `file:///C:/...`
                let norm = normalize_path(after_slash);
                return format!("file:///{norm}");
            }
            rest
        } else {
            rest
        };
        let norm = normalize_path(path_part);
        format!("file://{norm}")
    } else {
        trimmed.to_owned()
    }
}

/// Normalizes a shell executable or command token to a canonical lowercase basename.
///
/// Behavior:
/// - Trims surrounding ASCII whitespace and matching outer quotes (`"..."` / `'...'`).
/// - Extracts the final path component across both `/` and `\` separators.
/// - Strips common Windows executable extensions (`.exe`, `.cmd`, `.bat`, `.com`)
///   case-insensitively when the remaining stem is non-empty.
/// - Lowercases ASCII characters so case variations on Windows/macOS cannot bypass
///   executable policy lists.
/// - Never panics on arbitrary UTF-8 input.
pub fn normalize_command_name(raw: &str) -> String {
    let mut s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = s[1..s.len() - 1].trim();
    }

    let s = s.trim_end_matches(['/', '\\']);
    if s.is_empty() {
        return String::new();
    }

    let basename = s.rsplit(['/', '\\']).next().unwrap_or(s);
    if basename.is_empty() {
        return String::new();
    }

    let lower = basename.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stem) = lower.strip_suffix(ext).filter(|stem| !stem.is_empty()) {
            return stem.to_owned();
        }
    }

    lower
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    if s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_unc_root(after_leading_slashes: &str) -> Option<(String, &str)> {
    let mut parts = after_leading_slashes.splitn(3, '/');
    let server = parts.next()?;
    if server.is_empty() || server == "." || server == ".." {
        return None;
    }
    let share = parts.next()?;
    if share.is_empty() || share == "." || share == ".." {
        return None;
    }
    let tail = parts.next().unwrap_or("");
    Some((format!("//{server}/{share}"), tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_posix_and_relative_paths() {
        assert_eq!(normalize_path(""), "");
        assert_eq!(normalize_path("."), ".");
        assert_eq!(normalize_path("./"), ".");
        assert_eq!(normalize_path("./a/./b/../c"), "a/c");
        assert_eq!(normalize_path("a/.."), ".");
        assert_eq!(
            normalize_path("./sub/../../../.ssh/id_rsa"),
            "../../.ssh/id_rsa"
        );
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("///"), "/");
        assert_eq!(normalize_path("/a/b/../../.."), "/");
        assert_eq!(
            normalize_path("/home/user/repo/../../.ssh//id_rsa"),
            "/home/.ssh/id_rsa"
        );
    }

    #[test]
    fn normalize_windows_drive_unc_and_verbatim_paths() {
        assert_eq!(
            normalize_path(r"C:\Users\dev\..\.ssh\id_rsa"),
            "C:/Users/.ssh/id_rsa"
        );
        assert_eq!(
            normalize_path(r"c:\..\..\Windows\System32"),
            "C:/Windows/System32"
        );
        assert_eq!(normalize_path(r"c:\"), "C:/");
        assert_eq!(normalize_path("c:"), "C:");
        assert_eq!(normalize_path(r"c:foo\..\bar"), "C:bar");
        assert_eq!(
            normalize_path(r"\\?\C:\Users\me\..\.ssh\id_rsa"),
            "C:/Users/.ssh/id_rsa"
        );
        assert_eq!(
            normalize_path(r"\\server\share\dir\..\secret.txt"),
            "//server/share/secret.txt"
        );
        assert_eq!(
            normalize_path(r"\\server\share\..\..\escape.txt"),
            "//server/share/escape.txt"
        );
        assert_eq!(
            normalize_path(r"\\?\UNC\server\share\a\..\b"),
            "//server/share/b"
        );
        assert_eq!(normalize_path(r"\\server\share\.."), "//server/share");
        assert_eq!(normalize_path(r"\\server\..\evil"), "/evil");
        assert_eq!(normalize_path(r"\\"), "/");
        assert_eq!(normalize_path("//server"), "/server");
        assert_eq!(normalize_path("../../../etc/passwd"), "../../../etc/passwd");
        assert_eq!(normalize_path("/../../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_path("🚀/α/../β/\\γ"), "🚀/β/γ");
        assert_eq!(normalize_path("\0/a/../b"), "\0/b");
    }

    #[test]
    fn normalize_file_uris() {
        assert_eq!(
            normalize_file_uri("file:///home/user/repo/../../.ssh/id_rsa"),
            "file:///home/.ssh/id_rsa"
        );
        assert_eq!(
            normalize_file_uri(r"file:///C:\Users\me\..\.ssh\id_rsa"),
            "file:///C:/Users/.ssh/id_rsa"
        );
        assert_eq!(
            normalize_file_uri("https://example.com/path"),
            "https://example.com/path"
        );
    }

    #[test]
    fn normalize_command_names() {
        assert_eq!(normalize_command_name("/usr/bin/rm"), "rm");
        assert_eq!(
            normalize_command_name(r"C:\Windows\System32\DISKPART.EXE"),
            "diskpart"
        );
        assert_eq!(normalize_command_name("  /usr/local/bin/Git  "), "git");
        assert_eq!(normalize_command_name("npm.CMD"), "npm");
        assert_eq!(normalize_command_name("script.bat"), "script");
        assert_eq!(normalize_command_name("mkfs.ext4"), "mkfs.ext4");
        assert_eq!(normalize_command_name("\"rm\""), "rm");
        assert_eq!(normalize_command_name("'cargo.exe'"), "cargo");
        assert_eq!(normalize_command_name(".exe"), ".exe");
        assert_eq!(normalize_command_name(""), "");
        assert_eq!(normalize_command_name("///"), "");
    }
}
