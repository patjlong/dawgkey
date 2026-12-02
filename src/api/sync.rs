use std::path::Path;

use super::*;

fn git(args: &[&str]) -> io::Result<std::process::Output> {
    store::git_command(&paths::store())
        .args([
            "-c",
            "user.name=dawgkey",
            "-c",
            "user.email=dawgkey@local",
            "-c",
            if cfg!(windows) {
                "core.hooksPath=NUL"
            } else {
                "core.hooksPath=/dev/null"
            },
        ])
        .args(args)
        .env("GIT_ALLOW_PROTOCOL", "file:https:ssh")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .env("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .output()
}

fn output(args: &[&str]) -> Option<String> {
    let out = git(args).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn checked(args: &[&str]) -> Result<String, ApiError> {
    output(args).ok_or_else(git_error)
}

fn git_error() -> ApiError {
    ApiError::new(
        "internal",
        "The Git store operation failed.",
        "Check Git, remote access and repository status, then retry.",
    )
}

fn after_write(error: ApiError) -> ApiError {
    if error.code == "internal" {
        ApiError::partial()
    } else {
        error
    }
}

fn valid_url(url: &str) -> bool {
    if url.is_empty()
        || url.starts_with('-')
        || url.trim() != url
        || url.contains(['\r', '\n', '\0', '?', '#'])
    {
        return false;
    }
    if let Some((protocol, rest)) = url.split_once("://") {
        let authority = rest.split('/').next().unwrap_or_default();
        return match protocol {
            "https" => !authority.is_empty() && !authority.contains('@') && !rest.contains('\\'),
            "ssh" => {
                !authority.is_empty()
                    && !authority
                        .split('@')
                        .next()
                        .is_some_and(|user| authority.contains('@') && user.contains(':'))
            }
            "file" => rest.starts_with('/'),
            _ => false,
        };
    }
    if url.contains("::") {
        return false;
    }
    // A local path or Git's user@host:path SSH form. Git is restricted to the protocols above.
    Path::new(url).is_absolute()
        || !url.contains('@')
        || url.split_once(':').is_some_and(|(host, path)| {
            !host.is_empty() && !path.is_empty() && !host.contains(['/', '\\'])
        })
}

pub(super) fn remote_url() -> Option<String> {
    if !paths::store().join(".git").exists() {
        return None;
    }
    let remote = remote_name()?;
    output(&["remote", "get-url", &remote]).filter(|url| valid_url(url))
}

fn remote_name() -> Option<String> {
    let upstream = output(&[
        "rev-parse",
        "--abbrev-ref",
        "--symbolic-full-name",
        "@{upstream}",
    ]);
    let names = output(&["remote"])?;
    let mut remotes = names.lines();
    if let Some(upstream) = upstream {
        if let Some(name) = remotes.clone().find(|&name| {
            upstream
                .strip_prefix(name)
                .is_some_and(|s| s.starts_with('/'))
        }) {
            return Some(name.into());
        }
    }
    remotes
        .clone()
        .find(|&name| name == "origin")
        .or_else(|| remotes.next())
        .map(String::from)
}

fn existing_conflict() -> Result<(), ApiError> {
    let files: Vec<_> = checked(&["diff", "--name-only", "--diff-filter=U", "-z"])?
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let dot_git = paths::store().join(".git");
    if files.is_empty()
        && !dot_git.join("rebase-merge").exists()
        && !dot_git.join("rebase-apply").exists()
        && !dot_git.join("MERGE_HEAD").exists()
    {
        return Ok(());
    }
    let mut error = ApiError::conflict("Git has an unfinished merge or rebase.");
    error.data = Some(Box::new(json!({ "files": files })));
    Err(error)
}

fn commit_local() -> Result<bool, ApiError> {
    if !checked(&["ls-files", "-co", "--exclude-standard", "--", "staging/"])?.is_empty() {
        return Err(ApiError::conflict(
            "Git must ignore the staging directory before syncing.",
        ));
    }
    checked(&["add", "-A"])?;
    if checked(&["diff", "--cached", "--name-only"])?.is_empty() {
        return Ok(false);
    }
    checked(&[
        "commit",
        "-q",
        "-m",
        &format!(
            "dawgkey {} {}",
            store::device_name(),
            crate::when::now_iso()
        ),
    ])?;
    Ok(true)
}

fn ready() -> Result<(), ApiError> {
    if !paths::store().join(".git").exists() {
        return Err(ApiError::new(
            "not_setup",
            "The store has no Git repository.",
            "Run setup.init or connect the joined device with store.set_remote.",
        ));
    }
    existing_conflict()
}

fn finished(committed: bool, pulled: bool, pushed: bool) -> Reply {
    let at = store::note_sync().map_err(|_| ApiError::partial())?;
    Ok(Outcome::new(json!({
        "local_only": false, "committed": committed, "pulled": pulled, "pushed": pushed, "last_sync": at,
    })))
}

fn default_branch(remote: &str) -> Result<Option<String>, ApiError> {
    let refs = checked(&[
        "ls-remote",
        "--symref",
        "--",
        remote,
        "HEAD",
        "refs/heads/*",
    ])?;
    for line in refs.lines() {
        if let Some(branch) = line
            .strip_prefix("ref: refs/heads/")
            .and_then(|s| s.strip_suffix("\tHEAD"))
        {
            return Ok(Some(branch.into()));
        }
    }
    let mut branches = refs
        .lines()
        .filter_map(|line| line.split_once("\trefs/heads/").map(|(_, name)| name));
    match (branches.next(), branches.next()) {
        (None, _) => Ok(None),
        (Some(name), None) => Ok(Some(name.into())),
        _ => Err(ApiError::conflict(
            "The remote has several branches and no default branch.",
        )),
    }
}

fn has_head() -> bool {
    output(&["rev-parse", "--verify", "HEAD"]).is_some()
}

fn pull(remote: &str, branch: &str) -> Result<(), ApiError> {
    if output(&[
        "pull",
        "-q",
        "--rebase",
        "--autostash",
        "--",
        remote,
        branch,
    ])
    .is_none()
    {
        existing_conflict()?;
        return Err(git_error());
    }
    Ok(())
}

pub(super) fn run() -> Reply {
    ready()?;
    let remote = remote_name();
    let committed = commit_local()?;
    let Some(remote) = remote else {
        return Ok(Outcome::new(
            json!({ "local_only": true, "committed": committed, "pulled": false, "pushed": false }),
        ));
    };
    let branch = output(&[
        "rev-parse",
        "--abbrev-ref",
        "--symbolic-full-name",
        "@{upstream}",
    ])
    .and_then(|s| s.strip_prefix(&format!("{remote}/")).map(String::from));
    let branch = match branch {
        Some(branch) => Some(branch),
        None => default_branch(&remote)?,
    };
    if let Some(branch) = branch {
        pull(&remote, &branch).map_err(|e| if committed { after_write(e) } else { e })?;
        checked(&[
            "push",
            "-q",
            "-u",
            "--",
            &remote,
            &format!("HEAD:refs/heads/{branch}"),
        ])
        .map_err(after_write)?;
        finished(committed, true, true)
    } else {
        checked(&["push", "-q", "-u", "--", &remote, "HEAD"]).map_err(|e| {
            if committed {
                after_write(e)
            } else {
                e
            }
        })?;
        finished(committed, false, true)
    }
}

pub(super) fn set_remote(url: &str) -> Reply {
    if !valid_url(url) {
        return Err(ApiError::input("args.url", "Use a private HTTPS or SSH Git URL without embedded credentials, or a local repository path."));
    }
    let store_dir = paths::store();
    std::fs::create_dir_all(&store_dir).map_err(ApiError::internal)?;
    // Probe before modifying the configured remote. A joined device may have no store yet.
    let branch = default_branch(url)?;
    if !store_dir.join(".git").exists() {
        checked(&["init", "-q"])?;
    }
    ready()?;
    let has_head = has_head();
    let has_bootstrap = paths::roster_file().is_file();
    if branch.is_some() && !has_head && has_bootstrap {
        return Err(ApiError::conflict(
            "An existing remote cannot replace this device's uncommitted bootstrap roster.",
        ));
    }
    if branch.is_none() && !has_head && !has_bootstrap {
        return Err(ApiError::conflict(
            "The remote is empty. Push the enrolled store from the first device before joining.",
        ));
    }

    if output(&["remote", "get-url", "origin"]).is_some() {
        checked(&["remote", "set-url", "origin", url])?;
    } else {
        checked(&["remote", "add", "origin", url])?;
    }

    connect_origin(branch.as_deref(), has_head).map_err(after_write)
}

fn connect_origin(branch: Option<&str>, has_head: bool) -> Reply {
    if let Some(branch) = branch {
        checked(&[
            "fetch",
            "-q",
            "--",
            "origin",
            &format!("refs/heads/{branch}:refs/remotes/origin/{branch}"),
        ])?;
        let tracking = format!("origin/{branch}");
        if has_head {
            if output(&["merge-base", "--", "HEAD", &tracking]).is_none() {
                return Err(ApiError::conflict(
                    "The remote and local store have unrelated histories.",
                ));
            }
            pull("origin", branch)?;
            checked(&["branch", "--set-upstream-to", &tracking])?;
        } else {
            checked(&["checkout", "-q", "-b", branch, "--track", &tracking])?;
        }
        finished(false, true, false)
    } else {
        let committed = commit_local()?;
        checked(&["push", "-q", "-u", "--", "origin", "HEAD"])?;
        finished(committed, false, true)
    }
}
