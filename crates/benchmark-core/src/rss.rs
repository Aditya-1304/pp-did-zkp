use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub struct Measured<T> {
    pub value: T,

    pub elapsed_us: u64,

    // Retained for diagnostics and future raw-output extensions; the current
    // schema records peak RSS and the derived delta instead.
    #[allow(dead_code)]
    pub rss_before_kib: Option<u64>,

    pub peak_rss_kib: Option<u64>,

    pub rss_delta_kib: Option<u64>,
}

pub fn measure_with_rss<T, F>(sample_interval: Duration, operation: F) -> Measured<T>
where
    F: FnOnce() -> T,
{
    let before = current_rss_kib();

    let stop = Arc::new(AtomicBool::new(false));

    let peak = Arc::new(AtomicU64::new(before.unwrap_or(0)));

    let sampler = if cfg!(target_os = "linux") && before.is_some() {
        let stop = Arc::clone(&stop);

        let peak = Arc::clone(&peak);

        Some(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(current) = current_rss_kib() {
                    peak.fetch_max(current, Ordering::Relaxed);
                }

                thread::sleep(sample_interval);
            }
        }))
    } else {
        None
    };

    let started = Instant::now();

    let value = operation();

    let elapsed_us = duration_us(started.elapsed());

    if let Some(current) = current_rss_kib() {
        peak.fetch_max(current, Ordering::Relaxed);
    }

    stop.store(true, Ordering::Relaxed);

    if let Some(sampler) = sampler {
        let _ = sampler.join();
    }

    let peak = before.map(|_| peak.load(Ordering::Relaxed));

    let rss_delta_kib = match (before, peak) {
        (Some(before), Some(peak)) => Some(peak.saturating_sub(before)),

        _ => None,
    };

    Measured {
        value,

        elapsed_us,

        rss_before_kib: before,

        peak_rss_kib: peak,

        rss_delta_kib,
    }
}

pub fn current_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let contents = fs::read_to_string("/proc/self/status").ok()?;

        for line in contents.lines() {
            let Some(value) = line.strip_prefix("VmRSS:") else {
                continue;
            };

            let kib = value.split_whitespace().next()?.parse::<u64>().ok()?;

            return Some(kib);
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn duration_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
