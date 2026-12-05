use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tauri::Manager;
mod updates;
mod network;
mod performance;
mod extensions;
mod process_tree;
mod settings_crypto;

static RESOURCE_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn is_runtime_root(path: &Path) -> bool {
    path.join("scripts/misc/desktop_workspace.py").is_file()
        && (path.join("RELEASE.json").is_file() || path.join("AI-USAGE.md").is_file())
}

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn get_repo_root() -> Result<PathBuf, String> {
    if let Some(root) = std::env::var_os("REVERSELAB_ROOT") {
        let root = PathBuf::from(root);
        if is_runtime_root(&root) {
            return root.canonicalize().map_err(|e| e.to_string());
        }
        return Err("REVERSELAB_ROOT must point to an open-reverselab workspace".to_string());
    }
    let locations = [
        RESOURCE_ROOT.get().cloned(),
        std::env::current_exe().ok().and_then(|path| path.parent().map(|parent| parent.join("runtime"))),
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf)),
    ];
    for location in locations.into_iter().flatten() {
        for ancestor in location.ancestors() {
            if is_runtime_root(ancestor) {
                return ancestor.canonicalize().map_err(|e| e.to_string());
            }
        }
    }
    Err("Workspace not found. Start ReverseLab from the repository or set REVERSELAB_ROOT.".to_string())
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KbTechniqueItem {
    pub id: String,
    pub board: String,
    pub category: String,
    pub title: String,
    pub path: String,
    pub signals: Vec<String>,
    pub mcp_tools: Vec<String>,
    pub track: String,
    pub related_paths: Vec<String>,
}

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

#[tauri::command]
async fn workspace_operation(request: Value) -> Result<Value, String> {
    let permit = WORKSPACE_ACTIVITY.try_read().map_err(|_| "UPDATE_BUSY: Update installation is starting")?;
    if EXITING.load(std::sync::atomic::Ordering::SeqCst) { return Err("Application is closing".into()); }
    let root = get_repo_root()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        use std::io::Write;
        use std::process::Stdio;
        let mut command = Command::new("python");
        command.arg(root.join("scripts/misc/desktop_workspace.py"))
            .current_dir(root).env("PYTHONIOENCODING", "utf-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let (mut child, _tree) = process_tree::spawn(&mut command).map_err(|e| e.to_string())?;
        let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        child.stdin.take().ok_or("Workspace stdin unavailable")?.write_all(&input).map_err(|e| e.to_string())?;
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        let result: Value = serde_json::from_slice(&output.stdout).map_err(|e| format!("Workspace response: {}", e))?;
        if !output.status.success() { return Err(result["error"].as_str().unwrap_or("Workspace operation failed").to_string()); }
        Ok(result)
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_env_snapshot() -> Result<Value, String> {
    let env_path = if let Ok(custom) = std::env::var("REVERSELAB_ENV_DIR") {
        PathBuf::from(custom).join("env.md")
    } else if let Ok(profile) = std::env::var("USERPROFILE") {
        PathBuf::from(profile).join(".open-reverselab").join("env").join("env.md")
    } else {
        return Err("Unable to locate USERPROFILE".to_string());
    };

    if !env_path.exists() {
        return Ok(json!({
            "status": "missing",
            "message": "Environment snapshot env.md not found",
            "path": env_path.to_string_lossy()
        }));
    }

    let content = fs::read_to_string(&env_path).map_err(|e| e.to_string())?;

    // Parse markdown sections
    let mut current_section = String::new();
    let mut sections: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") {
            current_section = trimmed.trim_start_matches("## ").trim().to_string();
            sections.entry(current_section.clone()).or_default();
        } else if !current_section.is_empty() && (trimmed.starts_with("- ") || trimmed.starts_with("* ")) {
            sections
                .entry(current_section.clone())
                .or_default()
                .push(trimmed[2..].trim().to_string());
        }
    }

    Ok(json!({
        "status": "ok",
        "raw_path": env_path.to_string_lossy(),
        "sections": sections,
        "raw": content
    }))
}

#[tauri::command]
async fn triage_target(target: String, timeout_ms: Option<u64>, execution_id: Option<String>, route: Option<network::Route>, on_started: tauri::ipc::Channel<Value>) -> Result<Value, String> {
    let repo_root = get_repo_root()?;
    let script_path = repo_root.join("scripts").join("misc").join("triage_target.py");
    if !script_path.is_file() { return Err("Triage script not found".into()); }
    let script_json = serde_json::to_string(&script_path.to_string_lossy()).map_err(|e| e.to_string())?;
    let target_json = serde_json::to_string(&target).map_err(|e| e.to_string())?;
    let code = format!("import runpy, sys\nsys.argv = [{}, {}]\nrunpy.run_path({}, run_name='__main__')", script_json, target_json, script_json);
    let output = run_python_code(code, timeout_ms, execution_id, route, on_started).await?;
    if output["success"].as_bool() != Some(true) { return Err(output["stderr"].as_str().unwrap_or("Triage failed").to_string()); }
    serde_json::from_str(output["stdout"].as_str().unwrap_or("")).map_err(|e| format!("Invalid triage output: {}", e))
}

fn run_kb_command(args: &[&str]) -> Result<Value, String> {
    use std::process::Stdio;
    if EXITING.load(std::sync::atomic::Ordering::SeqCst) { return Err("Application is closing".into()); }
    let repo_root = get_repo_root()?;
    let script = repo_root.join("scripts").join("misc").join("desktop_kb.py");
    let mut command = Command::new("python");
    command.arg(script).args(args).current_dir(&repo_root)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let (child, _tree) = process_tree::spawn(&mut command).map_err(|e| format!("Failed to start knowledge base: {e}"))?;
    let output = child.wait_with_output()
        .map_err(|e| format!("Failed to read knowledge base: {}", e))?;
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        format!(
            "Invalid knowledge base response: {}. {}",
            e,
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    if !output.status.success() {
        return Err(parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Knowledge base request failed")
            .to_string());
    }
    Ok(parsed)
}

#[tauri::command]
async fn list_kb_techniques(track: Option<String>) -> Result<Vec<KbTechniqueItem>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let result = run_kb_command(&["list", "--track", track.as_deref().unwrap_or("both")])?;
        serde_json::from_value(result).map_err(|e| format!("Invalid knowledge catalog: {}", e))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn read_kb_doc(relative_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let result = run_kb_command(&["read", "--path", &relative_path])?;
        result
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "Invalid knowledge document response".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

static EXECUTIONS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>>> = std::sync::OnceLock::new();
static WORKSPACE_ACTIVITY: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());
static EXITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn cancel_executions_on_exit() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let executions = EXECUTIONS.get_or_init(Default::default);
    {
        let active = executions.lock().unwrap_or_else(|poison| poison.into_inner());
        EXITING.store(true, Ordering::SeqCst);
        for cancelled in active.values() { cancelled.store(true, Ordering::SeqCst); }
    }
    // Allow normal cancellation to reap children and clean temporary files while
    // the runtime is alive. Never hold the registry lock while workers finish.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && (executions.lock().is_ok_and(|active| !active.is_empty()) || WORKSPACE_ACTIVITY.try_write().is_err()) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tauri::command]
fn cancel_python_execution(execution_id: String) -> Result<bool, String> {
    let executions = EXECUTIONS.get_or_init(Default::default).lock().map_err(|e| e.to_string())?;
    if let Some(cancelled) = executions.get(&execution_id) {
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
async fn run_python_code(code: String, timeout_ms: Option<u64>, execution_id: Option<String>, route: Option<network::Route>, on_started: tauri::ipc::Channel<Value>) -> Result<Value, String> {
    let repo_root = get_repo_root()?;
    let execution_id = execution_id.unwrap_or_else(|| format!("python-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()));
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let mut executions = EXECUTIONS.get_or_init(Default::default).lock().map_err(|e| e.to_string())?;
        if EXITING.load(std::sync::atomic::Ordering::SeqCst) { return Err("Application is closing".into()); }
        if updates::INSTALLING.load(std::sync::atomic::Ordering::SeqCst) { return Err("UPDATE_BUSY: Update installation is starting".into()); }
        if executions.contains_key(&execution_id) { return Err("Execution is already running".into()); }
        executions.insert(execution_id.clone(), cancelled.clone());
    }
    if on_started.send(json!({ "kind": "started" })).is_err() {
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let result = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) || timeout_ms == Some(0) {
            return Ok(json!({ "success": false, "stdout": "", "stderr": "Execution cancelled or time budget exhausted", "execution_time_ms": 0, "stopped": true }));
        }
        {
            use std::io::{Read, Seek, Write};
            let mut cmd = Command::new("python");
            let prelude = if let Some(route) = &route { network::configure_python(&mut cmd, route)? } else { String::new() };
            // Keep proxy credentials out of the temporary source file.
            let code = if prelude.is_empty() { code } else { format!("{}\nexec(compile({}, '<goal>', 'exec'))", prelude, serde_json::to_string(&code).map_err(|e| e.to_string())?) };
            let mut script = tempfile::Builder::new().prefix("reverselab-").suffix(".py").tempfile().map_err(|e| e.to_string())?;
            script.write_all(code.as_bytes()).map_err(|e| e.to_string())?;
            let mut stdout = tempfile::tempfile().map_err(|e| e.to_string())?;
            let mut stderr = tempfile::tempfile().map_err(|e| e.to_string())?;
            cmd.arg(script.path()).current_dir(repo_root)
                .env("PYTHONIOENCODING", "utf-8")
                .stdout(stdout.try_clone().map_err(|e| e.to_string())?)
                .stderr(stderr.try_clone().map_err(|e| e.to_string())?);
            let start = std::time::Instant::now();
            let (mut child, tree) = process_tree::spawn(&mut cmd).map_err(|e| e.to_string())?;
            let (status, stopped) = process_tree::wait(&mut child, tree, &cancelled, timeout_ms, start).map_err(|e| e.to_string())?;
            let read_output = |file: &mut fs::File| -> Result<String, String> {
                let mut bytes = Vec::new();
                file.rewind().map_err(|e| e.to_string())?;
                file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                let mut text = String::from_utf8_lossy(&bytes).to_string();
                if let Some(route) = &route {
                    for secret in [&route.username, &route.password].into_iter().flatten().filter(|secret| !secret.is_empty()) {
                        text = text.replace(secret.as_str(), "[redacted]");
                        let encoded: String = reqwest::Url::parse("http://localhost").ok().and_then(|mut url| { url.set_password(Some(secret)).ok()?; Some(url.password()?.to_string()) }).unwrap_or_default();
                        if !encoded.is_empty() { text = text.replace(&encoded, "[redacted]"); }
                    }
                }
                Ok(text)
            };
            let mut stderr = read_output(&mut stderr)?;
            if stopped { stderr.push_str("\nExecution cancelled or time budget exhausted"); }
            Ok(json!({"success": status.success() && !stopped, "exit_code": status.code(), "stdout": read_output(&mut stdout)?, "stderr": stderr, "execution_time_ms": start.elapsed().as_millis() as u64, "stopped": stopped}))
        }
    }).await.map_err(|e| e.to_string());
    if let Ok(mut executions) = EXECUTIONS.get_or_init(Default::default).lock() { executions.remove(&execution_id); }
    result?
}

fn execution_expired(timeout_ms: Option<u64>, elapsed: std::time::Duration) -> bool {
    timeout_ms.is_some_and(|limit| elapsed >= std::time::Duration::from_millis(limit))
}

#[cfg(test)]
mod execution_tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn channel() -> tauri::ipc::Channel<Value> { tauri::ipc::Channel::new(|_| Ok(())) }

    #[tokio::test]
    async fn workspace_round_trip_preserves_unicode_and_respects_the_installer() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("工作区-🧪");
        let metadata = root.join(".reverselab");
        fs::create_dir_all(&metadata).unwrap();
        fs::write(metadata.join("workspace.json"), r#"{"version":1,"id":"00000000000000000000000000000000"}"#).unwrap();
        let snapshot = json!({"sessions": [{"id": "one", "title": "中文与𠮷"}], "records": {}});
        let save = json!({"action": "save", "root": root, "snapshot": snapshot});
        let install_permit = WORKSPACE_ACTIVITY.try_write().unwrap();
        assert!(workspace_operation(save.clone()).await.unwrap_err().contains("UPDATE_BUSY"));
        assert!(!metadata.join("goals.json").exists());
        drop(install_permit);
        workspace_operation(save).await.unwrap();
        assert_eq!(workspace_operation(json!({"action": "load", "root": root})).await.unwrap(), snapshot);
        let saved = save_analysis_report(
            "fixture.txt".into(), "fixture summary".into(), "print('fixture')".into(),
            Some("fixture-key".into()), Some("fixture-flag".into()), None, None, None, None,
            Some(root.to_str().unwrap().into()), None,
        ).await.unwrap();
        let report = Path::new(saved["report_path"].as_str().unwrap());
        assert!(report.canonicalize().unwrap().starts_with(
            metadata.join("reports/legacy").canonicalize().unwrap()
        ));
        assert!(fs::read_to_string(report).unwrap().contains("fixture-flag"));
        assert_eq!(fs::read_to_string(saved["script_path"].as_str().unwrap()).unwrap(), "print('fixture')");
    }

    struct RunningFixture { id: String, path: PathBuf }
    impl Drop for RunningFixture {
        fn drop(&mut self) {
            let _ = cancel_python_execution(self.id.clone());
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn only_an_explicit_execution_budget_expires() {
        for elapsed in [Duration::ZERO, Duration::from_secs(61), Duration::from_secs(86400)] {
            assert!(!execution_expired(None, elapsed));
        }
        assert!(!execution_expired(Some(120000), Duration::from_secs(61)));
        assert!(execution_expired(Some(120000), Duration::from_secs(120)));
        assert!(execution_expired(Some(0), Duration::ZERO));
        assert!(!execution_expired(Some(u64::MAX), Duration::from_secs(86400)));
    }

    #[tokio::test]
    async fn real_python_uses_optional_deadlines_and_preserves_full_output() {
        let complete = run_python_code("print('observed')".into(), None, None, None, channel()).await.unwrap();
        assert_eq!(complete["success"], true);
        assert_eq!(complete["stdout"].as_str().unwrap().trim_end(), "observed");
        let bounded = run_python_code("import time\ntime.sleep(60)".into(), Some(100), None, None, channel()).await.unwrap();
        assert_eq!(bounded["success"], false);
        assert_eq!(bounded["stopped"], true);
        assert!(bounded["stderr"].as_str().unwrap().contains("time budget exhausted"));
        let expired = run_python_code("raise RuntimeError('must not execute')".into(), Some(0), None, None, channel()).await.unwrap();
        assert_eq!(expired["execution_time_ms"], 0);
        assert!(!expired["stderr"].as_str().unwrap().contains("RuntimeError"));
        let full = run_python_code("print('x' * (4 * 1024 * 1024 + 1), end='')".into(), None, None, None, channel()).await.unwrap();
        assert_eq!(full["success"], true);
        assert_eq!(full["stdout"].as_str().unwrap().len(), 4 * 1024 * 1024 + 1);
    }

    fn sleeping_tree(marker: &Path) -> String {
        format!(
            "import json, os, subprocess, sys, time\nchild = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\nwith open({}, 'w') as output: json.dump([os.getpid(), child.pid], output)\ntime.sleep(60)",
            serde_json::to_string(&marker.to_string_lossy()).unwrap(),
        )
    }

    async fn tree_pids(marker: &Path) -> Vec<u32> {
        let started = Instant::now();
        loop {
            if let Ok(contents) = fs::read(marker) {
                if let Ok(pids) = serde_json::from_slice(&contents) { return pids; }
            }
            assert!(started.elapsed() < Duration::from_secs(10), "Python process tree did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn assert_tree_stopped(pids: &[u32]) {
        let stopped = Instant::now();
        let mut system = sysinfo::System::new();
        loop {
            let pids: Vec<_> = pids.iter().map(|pid| sysinfo::Pid::from_u32(*pid)).collect();
            system.refresh_processes_specifics(sysinfo::ProcessesToUpdate::Some(&pids), true, sysinfo::ProcessRefreshKind::nothing());
            if pids.iter().all(|pid| system.process(*pid).is_none()) { break; }
            assert!(stopped.elapsed() < Duration::from_secs(5), "A cancelled Python descendant is still running");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn manual_stop_terminates_a_real_python_process_tree() {
        let id = format!("execution-fixture-{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos());
        let fixture = RunningFixture { path: std::env::temp_dir().join(format!("{id}.json")), id: id.clone() };
        let running = tokio::spawn(run_python_code(sleeping_tree(&fixture.path), None, Some(id.clone()), None, channel()));
        let pids = tree_pids(&fixture.path).await;
        assert!(cancel_python_execution(id.clone()).unwrap());
        let result = running.await.unwrap().unwrap();
        assert_eq!(result["success"], false);
        assert_eq!(result["stopped"], true);
        assert!(!EXECUTIONS.get().unwrap().lock().unwrap().contains_key(&id));
        assert_tree_stopped(&pids).await;
    }

    #[tokio::test]
    #[ignore = "launched in a separate process to exercise actual host shutdown"]
    async fn closing_host_fixture() {
        let Some(marker) = std::env::var_os("REVERSELAB_CLOSE_FIXTURE") else { return; };
        let close_request = Path::new(&marker).with_file_name("close");
        let running = tokio::spawn(run_python_code(sleeping_tree(Path::new(&marker)), None, None, None, channel()));
        let deadline = Instant::now() + Duration::from_secs(15);
        while !close_request.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::task::spawn_blocking(cancel_executions_on_exit).await.unwrap();
        assert_eq!(running.await.unwrap().unwrap()["stopped"], true);
        assert!(run_python_code(String::new(), None, None, None, channel()).await.unwrap_err().contains("closing"));
    }

    #[tokio::test]
    async fn exiting_host_reaps_its_python_descendants() {
        use std::process::Stdio;
        for forced in if cfg!(windows) { &[false, true][..] } else { &[false][..] } {
            let directory = tempfile::tempdir().unwrap();
            let marker = directory.path().join("started.json");
            let mut host = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "execution_tests::closing_host_fixture", "--ignored"])
                .env("REVERSELAB_CLOSE_FIXTURE", &marker).env("TMP", directory.path()).env("TEMP", directory.path())
                .stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap();
            let pids = tree_pids(&marker).await;
            if *forced { host.kill().unwrap(); }
            else { fs::write(directory.path().join("close"), b"close").unwrap(); }
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = host.try_wait().unwrap() {
                    if !forced { assert!(status.success()); }
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = host.kill();
                    let _ = host.wait();
                    panic!("host shutdown stalled");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_tree_stopped(&pids).await;
        }
    }
}

#[tauri::command]
async fn save_analysis_report(
    target: String,
    summary: String,
    script: String,
    key: Option<String>,
    flag: Option<String>,
    goal_id: Option<String>,
    track: Option<String>,
    attempt: Option<u64>,
    execution_output: Option<Value>,
    workspace_root: Option<String>,
    goal_verification: Option<Value>,
) -> Result<Value, String> {
    workspace_operation(json!({
        "action": "legacy-report", "root": workspace_root,
        "report": {
            "target": target, "summary": summary, "script": script, "key": key, "flag": flag,
            "goalId": goal_id, "track": track, "attempt": attempt, "executionOutput": execution_output,
            "goalVerification": goal_verification,
        }
    })).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(updates::UpdateState::default())
        .manage(performance::PerformanceState::default())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            if let Ok(directory) = app.path().resource_dir() { let _ = RESOURCE_ROOT.set(directory.join("runtime")); }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            settings_crypto::protect_settings,
            settings_crypto::unprotect_settings,
            network::network_request,
            network::network_cancel,
            network::network_probe,
            performance::performance_sample,
            performance::performance_stop,
            updates::update_installation_info,
            updates::update_check,
            updates::update_download,
            updates::update_install,
            greet,
            workspace_operation,
            extensions::extensions_operation,
            extensions::mcp_operation,
            get_env_snapshot,
            triage_target,
            list_kb_techniques,
            read_kb_doc,
            run_python_code,
            cancel_python_execution,
            save_analysis_report
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_, event| {
            if matches!(event, tauri::RunEvent::Exit) { cancel_executions_on_exit(); }
        });
}
