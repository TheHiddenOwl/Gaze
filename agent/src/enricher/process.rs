use edr_common::schema::ProcessContext;
use std::sync::Mutex;
use lru::LruCache;
use std::num::NonZeroUsize;
use chrono::{DateTime, Utc, TimeZone};
use std::path::Path;

#[cfg(windows)]
use windows::Win32::System::Threading::*;
#[cfg(windows)]
use windows::Win32::Foundation::*;
#[cfg(windows)]
use windows::Win32::Security::*;
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::*;
#[cfg(windows)]
use windows::core::PWSTR;

pub struct ProcessEnricher {
    cache: Mutex<LruCache<(u32, u64), ProcessContext>>,
}

impl ProcessEnricher {
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(max_entries).unwrap())),
        }
    }

    pub fn enrich(&self, pid: u32) -> anyhow::Result<ProcessContext> {
        if pid == 0 {
            return Ok(ProcessContext {
                pid: 0,
                name: "[Idle]".to_string(),
                path: None,
                sha256: None,
                parent_pid: None,
                parent_name: None,
                username: None,
                session_id: None,
                created_at: None,
            });
        }
        if pid == 4 {
            return Ok(ProcessContext {
                pid: 4,
                name: "[System]".to_string(),
                path: None,
                sha256: None,
                parent_pid: None,
                parent_name: None,
                username: Some("NT AUTHORITY\\SYSTEM".to_string()),
                session_id: Some(0),
                created_at: None,
            });
        }

        #[cfg(windows)]
        {
            let (handle, creation_time) = match self.open_process_and_get_time(pid) {
                Ok(res) => res,
                Err(_) => {
                    return Ok(self.dummy_context(pid));
                }
            };

            {
                let mut cache = self.cache.lock().unwrap();
                if let Some(ctx) = cache.get(&(pid, creation_time)) {
                    return Ok(ctx.clone());
                }
            }

            let ctx = self.build_context(pid, handle, creation_time);

            {
                let mut cache = self.cache.lock().unwrap();
                cache.put((pid, creation_time), ctx.clone());
            }

            Ok(ctx)
        }

        #[cfg(not(windows))]
        {
            Ok(self.dummy_context(pid))
        }
    }

    fn dummy_context(&self, pid: u32) -> ProcessContext {
        ProcessContext {
            pid,
            name: format!("pid_{}", pid),
            path: None,
            sha256: None,
            parent_pid: None,
            parent_name: None,
            username: None,
            session_id: None,
            created_at: None,
        }
    }

    #[cfg(windows)]
    fn open_process_and_get_time(&self, pid: u32) -> anyhow::Result<(HANDLE, u64)> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?;
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();

            GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)?;
            let creation_time = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
            Ok((handle, creation_time))
        }
    }

    #[cfg(windows)]
    fn build_context(&self, pid: u32, handle: HANDLE, creation_time: u64) -> ProcessContext {
        let path = self.get_process_path(handle);
        let name = path.as_ref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("pid_{}", pid));

        let sha256 = path.as_ref().and_then(|p| self.hash_file(p));
        let username = self.get_username(handle);
        let session_id = self.get_session_id(pid);
        let created_at = self.filetime_to_datetime(creation_time);

        let (parent_pid, parent_name) = self.get_parent_info(handle);

        ProcessContext {
            pid,
            name,
            path,
            sha256,
            parent_pid,
            parent_name,
            username,
            session_id,
            created_at: Some(created_at),
        }
    }

    #[cfg(windows)]
    fn get_parent_info(&self, handle: HANDLE) -> (Option<u32>, Option<String>) {
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::System::WindowsProgramming::NtQueryInformationProcess;
        use windows::Win32::System::Threading::PROCESS_BASIC_INFORMATION;

        unsafe {
            let mut pbi = PROCESS_BASIC_INFORMATION::default();
            let mut return_len = 0;
            let status = NtQueryInformationProcess(
                handle,
                windows::Win32::System::Threading::ProcessBasicInformation,
                &mut pbi as *mut _ as *mut _,
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut return_len,
            );

            if status.is_ok() {
                let ppid = pbi.InheritedFromUniqueProcessId as u32;
                if ppid == 0 {
                    return (None, None);
                }

                // Try to get parent name from cache or OS
                let parent_name = match self.get_parent_name(ppid) {
                    Ok(name) => Some(name),
                    Err(_) => None,
                };

                (Some(ppid), parent_name)
            } else {
                (None, None)
            }
        }
    }

    #[cfg(windows)]
    fn get_parent_name(&self, ppid: u32) -> anyhow::Result<String> {
        // This could recurse or just do a quick look
        // For parent name, let's just do a limited open and query
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, ppid)?;
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size).is_ok() {
                let path = String::from_utf16_lossy(&buf[..size as usize]);
                if let Some(name) = Path::new(&path).file_name().and_then(|n| n.to_str()) {
                    return Ok(name.to_string());
                }
            }
            Ok(format!("pid_{}", ppid))
        }
    }

    #[cfg(windows)]
    fn get_process_path(&self, handle: HANDLE) -> Option<String> {
        unsafe {
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            if QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size).is_ok() {
                Some(String::from_utf16_lossy(&buf[..size as usize]))
            } else {
                None
            }
        }
    }

    fn hash_file(&self, path: &str) -> Option<String> {
        use sha2::{Sha256, Digest};
        use std::io::Read;
        use std::fs::File;

        let mut file = File::open(path).ok()?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 8192];
        while let Ok(n) = file.read(&mut buffer) {
            if n == 0 { break; }
            hasher.update(&buffer[..n]);
        }
        Some(hex::encode(hasher.finalize()))
    }

    #[cfg(windows)]
    fn get_username(&self, handle: HANDLE) -> Option<String> {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_err() {
                return None;
            }
            let mut size = 0;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut size);
            let mut buf = vec![0u8; size as usize];
            if GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut _), size, &mut size).is_ok() {
                let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut name = vec![0u16; 256];
                let mut name_size = name.len() as u32;
                let mut domain = vec![0u16; 256];
                let mut domain_size = domain.len() as u32;
                let mut use_ = SID_NAME_USE::default();
                if LookupAccountSidW(None, token_user.User.Sid, PWSTR(name.as_mut_ptr()), &mut name_size, PWSTR(domain.as_mut_ptr()), &mut domain_size, &mut use_).is_ok() {
                    let name_str = String::from_utf16_lossy(&name[..name_size as usize]);
                    let domain_str = String::from_utf16_lossy(&domain[..domain_size as usize]);
                    return Some(format!("{}\\{}", domain_str, name_str));
                }
            }
            None
        }
    }

    #[cfg(windows)]
    fn get_session_id(&self, pid: u32) -> Option<u32> {
        unsafe {
            let mut session_id = 0;
            if ProcessIdToSessionId(pid, &mut session_id).is_ok() {
                Some(session_id)
            } else {
                None
            }
        }
    }

    #[allow(dead_code)]
    fn filetime_to_datetime(&self, filetime: u64) -> DateTime<Utc> {
        let unix_epoch_as_filetime: u64 = 116444736000000000;
        let intervals_since_epoch = if filetime > unix_epoch_as_filetime {
            filetime - unix_epoch_as_filetime
        } else {
            0
        };
        let secs = (intervals_since_epoch / 10_000_000) as i64;
        let nsecs = (intervals_since_epoch % 10_000_000 * 100) as u32;
        Utc.timestamp_opt(secs, nsecs).unwrap()
    }
}
