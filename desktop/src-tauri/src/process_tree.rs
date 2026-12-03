use std::io;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
mod platform {
    use super::*;
    use std::mem::size_of;
    use std::os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    };
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD,
                THREADENTRY32,
            },
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
                SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            Threading::{OpenThread, ResumeThread, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME},
        },
    };

    pub struct ProcessTree {
        _job: OwnedHandle,
    }

    fn job() -> io::Result<OwnedHandle> {
        // The job handle is private to this process. The kernel kills its members
        // when this handle closes, including when the desktop itself is terminated.
        unsafe {
            let raw = CreateJobObjectW(null(), null());
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let handle = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(handle)
        }
    }

    fn resume(child: &Child) -> io::Result<()> {
        // Stable std exposes the process handle but not the primary thread handle.
        // The process has only its initial, suspended thread at this point.
        unsafe {
            let raw = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if raw == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let snapshot = OwnedHandle::from_raw_handle(raw);
            let mut entry = THREADENTRY32 {
                dwSize: size_of::<THREADENTRY32>() as u32,
                ..Default::default()
            };
            let mut found = Thread32First(snapshot.as_raw_handle(), &mut entry);
            while found != 0 {
                if entry.th32OwnerProcessID == child.id() {
                    let raw = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if raw.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    let thread = OwnedHandle::from_raw_handle(raw);
                    if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }
                found = Thread32Next(snapshot.as_raw_handle(), &mut entry);
            }
            Err(io::Error::last_os_error())
        }
    }

    pub fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        let job = job()?;
        let mut child = command
            .creation_flags(crate::CREATE_NO_WINDOW | CREATE_SUSPENDED)
            .spawn()?;
        // Attach before any Python or extension code can start descendants.
        let attached =
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) };
        let ready = if attached == 0 {
            Err(io::Error::last_os_error())
        } else {
            resume(&child)
        };
        if let Err(error) = ready {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, ProcessTree { _job: job }))
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::process::CommandExt;

    pub struct ProcessTree(u32);

    pub fn spawn(command: &mut Command) -> io::Result<(Child, ProcessTree)> {
        let child = command.process_group(0).spawn()?;
        let group = ProcessTree(child.id());
        Ok((child, group))
    }

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            // This group was created for this child before exec. An empty group has no members.
            unsafe {
                libc::killpg(self.0 as libc::pid_t, libc::SIGKILL);
            }
        }
    }
}

pub use platform::spawn;

pub fn wait(
    child: &mut Child,
    tree: platform::ProcessTree,
    cancelled: &AtomicBool,
    timeout_ms: Option<u64>,
    start: Instant,
) -> io::Result<(ExitStatus, bool)> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((status, false));
        }
        if cancelled.load(Ordering::SeqCst) || crate::execution_expired(timeout_ms, start.elapsed())
        {
            drop(tree);
            let _ = child.kill();
            return child.wait().map(|status| (status, true));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
