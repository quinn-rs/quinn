use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    acked_time: Option<Instant>,
    prev_acked_time: Option<Instant>,
    last_sent_bytes: u64,
    sent_time: Option<Instant>,
    prev_sent_time: Option<Instant>,
    max_filter: MinMax,
    bytes_acked_this_window: u64,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64) {
        self.last_sent_bytes = bytes;
        self.prev_sent_time = self.sent_time;
        self.sent_time = Some(now);
    }

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        round: u64,
        app_limited: bool,
    ) {
        self.bytes_acked_this_window = self.bytes_acked_this_window.saturating_add(bytes);
        self.prev_acked_time = self.acked_time;
        self.acked_time = Some(now);

        let Some(prev_sent_time) = self.prev_sent_time else {
            return;
        };

        let send_rate = match self.sent_time {
            Some(sent_time) if sent_time > prev_sent_time => {
                Self::bw_from_delta(self.last_sent_bytes, sent_time - prev_sent_time).unwrap_or(0)
            }
            _ => u64::MAX, // will take the min of send and ack, so this is just a skip
        };

        let ack_rate = match self.prev_acked_time {
            Some(prev_acked_time) => {
                Self::bw_from_delta(bytes, now.saturating_duration_since(prev_acked_time))
                    .unwrap_or(0)
            }
            None => 0,
        };

        let bandwidth = send_rate.min(ack_rate);
        if !app_limited && self.max_filter.get() < bandwidth {
            self.max_filter.update_max(round, bandwidth);
        }
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.bytes_acked_this_window
    }

    pub(crate) fn end_acks(&mut self, _current_round: u64, _app_limited: bool) {
        self.bytes_acked_this_window = 0;
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        let bytes_per_second = (bytes as u128 * 1_000_000_000) / window_duration_ns;
        Some(if bytes_per_second > u64::MAX as u128 {
            u64::MAX
        } else {
            bytes_per_second as u64
        })
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bw_from_delta_does_not_truncate_long_duration() {
        // 2^64 nanoseconds: truncating to u64 would divide by zero.
        let delta = Duration::new(18_446_744_073, 709_551_616);
        assert_eq!(BandwidthEstimation::bw_from_delta(1, delta), Some(0));
    }

    #[test]
    fn bandwidth_samples_remain_nonzero_after_large_totals() {
        let mut bw = BandwidthEstimation::default();
        let start = Instant::now();

        bw.on_sent(start, u64::MAX);
        bw.on_ack(start + Duration::from_millis(10), start, u64::MAX, 0, true);
        assert_eq!(bw.bytes_acked_this_window(), u64::MAX);
        bw.end_acks(0, true);
        assert_eq!(bw.bytes_acked_this_window(), 0);

        let step = Duration::from_millis(10);
        bw.on_sent(start + step, 1200);
        bw.on_sent(start + step * 2, 1200);
        bw.on_ack(start + step * 3, start + step, 1200, 1, false);
        assert_eq!(bw.bytes_acked_this_window(), 1200);
        assert_eq!(bw.get_estimate(), 60_000);
        bw.end_acks(1, false);

        bw.on_sent(start + step * 3, 1200);
        bw.on_ack(start + step * 4, start + step * 2, 1200, 1, false);
        assert_eq!(bw.bytes_acked_this_window(), 1200);
        assert_eq!(bw.get_estimate(), 120_000);
    }
}
