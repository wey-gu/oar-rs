use super::*;
use std::{ffi::OsString, fs};
#[cfg(target_os = "macos")]
use tokio::process::Command;

fn directory(env: &Environment, key: &str) -> Option<PathBuf> {
    env_value(env, key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn home(env: &Environment) -> Option<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if env.keys().any(|k| k.eq_ignore_ascii_case(key)) {
        return directory(env, key);
    }
    std::env::home_dir().filter(|p| p.is_absolute())
}

/// An ordered snapshot of absolute PATH entries and common installer locations.
/// Rebuild after installing a CLI or changing the environment.
pub struct SearchPath {
    dirs: Vec<PathBuf>,
    #[cfg(windows)]
    env: Environment,
}

impl SearchPath {
    pub fn new(env: &Environment) -> Self {
        let mut dirs: Vec<_> = env_value(env, "PATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        if let Some(root) = directory(env, "GROK_HOME") {
            dirs.push(root.join("bin"));
        }
        let home = home(env);
        if let Some(root) = &home {
            dirs.extend(
                [
                    ".local/bin",
                    ".antigravity/bin",
                    ".antigravity/antigravity/bin",
                    ".claude/local",
                    ".bun/bin",
                    ".npm-global/bin",
                    ".cargo/bin",
                    ".opencode/bin",
                    ".kimi-code/bin",
                    ".kilo/bin",
                    ".mimocode/bin",
                    ".grok/bin",
                    ".dsh/bin",
                    ".qoder/bin",
                    ".volta/bin",
                    "bin",
                ]
                .map(|suffix| root.join(suffix)),
            );
        }
        #[cfg(unix)]
        dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map(PathBuf::from));
        #[cfg(target_os = "macos")]
        dirs.extend(
            [
                "/Applications/Antigravity.app/Contents/Resources/app/bin",
                "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli",
                "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin",
            ]
            .map(PathBuf::from),
        );
        if let Some(root) = &home {
            for versions in [".nvm/versions/node", ".volta/tools/image/node"] {
                if let Ok(entries) = fs::read_dir(root.join(versions)) {
                    let mut bins: Vec<_> =
                        entries.flatten().map(|e| e.path().join("bin")).collect();
                    bins.sort_unstable();
                    dirs.extend(bins.into_iter().rev());
                }
            }
        }
        #[cfg(windows)]
        {
            if let Some(roaming) = directory(env, "APPDATA") {
                dirs.push(roaming.join("npm"));
            }
            if let Some(local) = directory(env, "LOCALAPPDATA") {
                dirs.extend(
                    [
                        "Programs",
                        "Microsoft/WinGet/Links",
                        "agy/bin",
                        "devin/cli/bin",
                    ]
                    .map(|suffix| local.join(suffix)),
                );
            }
        }
        let mut seen = HashSet::new();
        dirs.retain(|d| {
            d.is_absolute() && std::env::join_paths([d]).is_ok() && seen.insert(d.clone())
        });
        Self {
            #[cfg(windows)]
            env: {
                let mut overlay = env.clone();
                set_env_value(
                    &mut overlay,
                    "PATH",
                    std::env::join_paths(&dirs)
                        .ok()
                        .and_then(|s| s.into_string().ok()),
                );
                overlay
            },
            dirs,
        }
    }

    pub fn child_path(&self) -> OsString {
        std::env::join_paths(&self.dirs).unwrap_or_default()
    }

    /// Skip unusable candidates so a stale wrapper cannot mask a later binary.
    pub fn find(&self, agent: Agent) -> Option<PathBuf> {
        for dir in &self.dirs {
            for binary in agent.binaries() {
                let file = dir.join(binary);
                #[cfg(windows)]
                for suffix in ["exe", "cmd", "bat"] {
                    let candidate = file.with_extension(suffix);
                    if candidate.is_file()
                        && launch(&candidate, &self.env)
                            .and_then(|cmd| cmd.command())
                            .is_ok()
                    {
                        return Some(candidate);
                    }
                }
                #[cfg(not(windows))]
                if file.is_file() {
                    #[cfg(unix)]
                    if nix::unistd::access(&file, nix::unistd::AccessFlags::X_OK).is_err() {
                        continue;
                    }
                    return Some(file);
                }
            }
        }
        None
    }
}

fn launch(path: &Path, env: &Environment) -> Result<Launch> {
    if !path.is_absolute() {
        return Err(Error::invalid("expected an absolute executable path"));
    }
    let launch = Launch::new(path).env(env);
    #[cfg(windows)]
    let launch = Launch {
        hide_console: true,
        ..launch
    };
    Ok(launch)
}

/// Bounded, redacted diagnostics from an explicit maintenance command.
pub struct CommandResult {
    pub success: bool,
    pub timed_out: bool,
    pub prompted: bool,
    pub output: String,
}

/// Run a trusted executable directly, with closed stdin and a deadline.
/// If a marker appears on either pipe the command is stopped, even when
/// waiting for confirmation without a newline. No response is sent.
pub async fn run_command(
    path: &Path,
    env: &Environment,
    cwd: Option<&Path>,
    args: impl IntoIterator<Item = impl Into<String>>,
    budget: Duration,
    stop_on: Option<&str>,
) -> Result<CommandResult> {
    let mut cmd = launch(path, env)?.args(args);
    if let Some(cwd) = cwd {
        if !cwd.is_absolute() {
            return Err(Error::invalid("expected an absolute working directory"));
        }
        cmd = cmd.cwd(cwd);
    }
    if stop_on.is_some_and(|s| s.is_empty() || s.len() > 1024) {
        return Err(Error::invalid("prompt marker must contain 1 to 1024 bytes"));
    }
    let control = crate::process::OutputControl {
        stop_on: stop_on.map(str::as_bytes),
        ..Default::default()
    };
    let result = cmd
        .isolated_controlled(None, budget, "command", budget, &control)
        .await?;
    let prompted = control.stopped.is_cancelled();
    Ok(CommandResult {
        success: !prompted && result.code == Some(0),
        timed_out: result.timed_out,
        prompted,
        output: result.output,
    })
}

/// Presence hints only. Even a locally configured account may have expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Login {
    Ready,
    NeedsLogin,
    Unknown,
}

pub struct Inspection {
    pub version: String,
    pub login: Login,
}

pub(super) async fn query(
    path: &Path,
    env: &Environment,
    args: &[&str],
    budget: Duration,
) -> Result<String> {
    let scratch = workspace()?;
    let output = launch(path, env)?
        .cwd(scratch.path())
        .args(args.iter().copied())
        .capture(budget, None)
        .await?;
    Ok(
        if output.stdout.is_empty()
            || (!output.success && args.ends_with(&["--help"]) && !output.stderr.is_empty())
        {
            output.stderr
        } else {
            output.stdout
        },
    )
}

async fn version(path: &Path, env: &Environment, budget: Duration) -> String {
    let result = query(path, env, &["--version"], budget)
        .await
        .unwrap_or_default();
    result
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(60)
        .collect()
}

fn hint(present: bool) -> Login {
    if present {
        Login::Ready
    } else {
        Login::Unknown
    }
}

fn checked(present: bool) -> Login {
    if present {
        Login::Ready
    } else {
        Login::NeedsLogin
    }
}

#[cfg(target_os = "macos")]
async fn antigravity_login() -> Login {
    use std::process::Stdio;
    // Metadata lookup only. Do not request or capture the password.
    let mut query = Command::new("/usr/bin/security");
    query
        .args(["find-generic-password", "-s", "gemini", "-a", "antigravity"])
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = async { crate::process::spawn(&mut query)?.wait().await };
    match tokio::time::timeout(Duration::from_secs(5), status).await {
        Ok(Ok(status)) => checked(status.success()),
        _ => Login::Unknown,
    }
}

async fn login(target: &Target) -> Login {
    let env = &target.env;
    let home = home(env);
    let exists = |suffix: &str| home.as_ref().is_some_and(|p| p.join(suffix).exists());
    let defined = |key: &str| env_value(env, key).is_some();
    match target.agent {
        Agent::Claude => {
            let Ok(status) = query(
                &target.executable,
                env,
                &["auth", "status", "--json"],
                Duration::from_secs(10),
            )
            .await
            else {
                return Login::Unknown;
            };
            status
                .find('{')
                .and_then(|i| {
                    serde_json::Deserializer::from_str(&status[i..])
                        .into_iter::<Value>()
                        .next()?
                        .ok()
                })
                .and_then(|v| v["loggedIn"].as_bool())
                .map_or(Login::Unknown, checked)
        }
        Agent::Codex => directory(env, "CODEX_HOME")
            .or_else(|| home.map(|p| p.join(".codex")))
            .map_or(Login::Unknown, |p| checked(p.join("auth.json").is_file())),
        #[cfg(target_os = "macos")]
        Agent::Antigravity => antigravity_login().await,
        Agent::Copilot => {
            hint(defined("GH_TOKEN") || defined("GITHUB_TOKEN") || exists(".copilot"))
        }
        Agent::Dsh => hint(defined("DEEPSEEK_API_KEY") || exists(".dsh")),
        Agent::Gemini => hint(defined("GEMINI_API_KEY") || exists(".gemini/oauth_creds.json")),
        Agent::Grok => hint(defined("XAI_API_KEY") || exists(".grok")),
        Agent::Kimi => hint(exists(".kimi/credentials")),
        _ => Login::Unknown,
    }
}

impl Pool {
    /// Read a bounded version line. Use the executable's own update policy
    /// except for agy, whose startup update can block a GUI for minutes.
    pub async fn version(
        &self,
        path: &Path,
        env: &Environment,
        budget: Duration,
    ) -> Result<String> {
        self.run(async {
            let mut env = env.clone();
            if path
                .file_stem()
                .is_some_and(|s| s.eq_ignore_ascii_case("agy"))
            {
                Agent::Antigravity.configure(&mut env);
            }
            Ok(version(path, &env, budget).await)
        })
        .await
    }

    /// Best-effort version and login hints. Never reads credential files.
    pub async fn inspect(&self, target: &Target) -> Result<Inspection> {
        self.run(async {
            target.validate()?;
            let mut env = target.env.clone();
            target.agent.configure(&mut env);
            let version = version(&target.executable, &env, Duration::from_secs(8)).await;
            Ok(Inspection {
                version,
                login: login(target).await,
            })
        })
        .await
    }

    /// Confirm ACP session creation without sending a prompt. For CLIs that
    /// can open a login browser, and for native protocols, return a login hint.
    pub async fn probe(&self, target: &Target) -> Result<Login> {
        self.run(async {
            target.validate()?;
            match target.agent {
                Agent::Claude | Agent::Codex | Agent::Antigravity => Ok(login(target).await),
                _ => match self.catalog(target).await {
                    Ok(_) => Ok(Login::Ready),
                    Err(e)
                        if e.to_string().to_lowercase().contains("auth")
                            || e.to_string().contains("登录") =>
                    {
                        Ok(Login::NeedsLogin)
                    }
                    Err(e) => Err(e),
                },
            }
        })
        .await
    }
}
