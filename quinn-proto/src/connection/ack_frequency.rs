use crate::Duration;
use crate::connection::spaces::PendingAcks;
use crate::frame::AckFrequency;
use crate::transport_parameters::TransportParameters;
use crate::{AckFrequencyConfig, TIMER_GRANULARITY, TransportError, VarInt, packet::SpaceId};

/// State associated to ACK frequency
pub(super) struct AckFrequencyState {
    //
    // Sending ACK_FREQUENCY frames
    //
    in_flight_ack_frequency_frame: Option<(u64, Duration, VarInt)>,
    next_outgoing_sequence_number: VarInt,
    pub(super) peer_max_ack_delay: Duration,
    peer_ack_eliciting_threshold: VarInt,

    //
    // Receiving ACK_FREQUENCY frames
    //
    last_ack_frequency_frame: Option<u64>,
    pub(super) max_ack_delay: Duration,
}

impl AckFrequencyState {
    /// Returns the ack-eliciting threshold that should be requested of the peer when sending an
    /// ACK_FREQUENCY frame
    ///
    /// The configured threshold is an upper bound. The requested threshold is kept low enough for
    /// the peer to acknowledge about `ACKS_PER_WINDOW` times per congestion window, so a small
    /// window (such as the first flight of a connection, or a window shrunk by a loss) is not
    /// stalled until the peer's `max_ack_delay` expires.
    pub(super) fn candidate_ack_eliciting_threshold(
        config: &AckFrequencyConfig,
        window: u64,
        mtu: u16,
    ) -> VarInt {
        let window_packets = window / u64::from(mtu.max(1));
        let threshold = (window_packets / ACKS_PER_WINDOW).saturating_sub(1);
        Ord::min(
            config.ack_eliciting_threshold,
            VarInt::from_u64(threshold).unwrap_or(VarInt::MAX),
        )
    }

    pub(super) fn new(default_max_ack_delay: Duration) -> Self {
        Self {
            in_flight_ack_frequency_frame: None,
            next_outgoing_sequence_number: VarInt(0),
            peer_max_ack_delay: default_max_ack_delay,
            peer_ack_eliciting_threshold: DEFAULT_ACK_ELICITING_THRESHOLD,

            last_ack_frequency_frame: None,
            max_ack_delay: default_max_ack_delay,
        }
    }

    /// Returns the `max_ack_delay` that should be requested of the peer when sending an
    /// ACK_FREQUENCY frame
    pub(super) fn candidate_max_ack_delay(
        &self,
        rtt: Duration,
        config: &AckFrequencyConfig,
        peer_params: &TransportParameters,
    ) -> Duration {
        let min_ack_delay =
            Duration::from_micros(peer_params.min_ack_delay.map_or(0, |x| x.into()));

        // Use the peer's max_ack_delay if no custom max_ack_delay was provided in the config
        let candidate = config.max_ack_delay.unwrap_or(self.peer_max_ack_delay);

        // Must be no smaller than the `min_ack_delay` advertised by the peer
        Ord::max(
            // Should be less than the RTT (itself at least `MIN_AUTOMATIC_ACK_DELAY`)
            Ord::min(candidate, Ord::max(rtt, MIN_AUTOMATIC_ACK_DELAY)),
            min_ack_delay,
        )
    }

    /// Returns the `max_ack_delay` for the purposes of calculating the PTO
    ///
    /// This `max_ack_delay` is defined as the maximum of the peer's current `max_ack_delay` and all
    /// in-flight `max_ack_delay`s (i.e. proposed values that haven't been acknowledged yet, but
    /// might be already in use by the peer).
    pub(super) fn max_ack_delay_for_pto(&self) -> Duration {
        // Note: we have at most one in-flight ACK_FREQUENCY frame
        if let Some((_, max_ack_delay, _)) = self.in_flight_ack_frequency_frame {
            self.peer_max_ack_delay.max(max_ack_delay)
        } else {
            self.peer_max_ack_delay
        }
    }

    /// Returns the next sequence number for an ACK_FREQUENCY frame
    pub(super) fn next_sequence_number(&mut self) -> VarInt {
        assert!(self.next_outgoing_sequence_number <= VarInt::MAX);

        let seq = self.next_outgoing_sequence_number;
        self.next_outgoing_sequence_number.0 += 1;
        seq
    }

    /// Returns true if we should send an ACK_FREQUENCY frame
    ///
    /// A lower ack-eliciting threshold is requested at once. A higher one waits until the frame in
    /// flight is acknowledged, which limits the updates of a growing window to about one per RTT.
    pub(super) fn should_send_ack_frequency(
        &self,
        rtt: Duration,
        window: u64,
        mtu: u16,
        config: &AckFrequencyConfig,
        peer_params: &TransportParameters,
    ) -> bool {
        if self.next_outgoing_sequence_number.0 == 0 {
            // Always send at startup
            return true;
        }
        let (current_delay, current_threshold) = self.in_flight_ack_frequency_frame.map_or(
            (self.peer_max_ack_delay, self.peer_ack_eliciting_threshold),
            |(_, delay, threshold)| (delay, threshold),
        );
        let desired_threshold = Self::candidate_ack_eliciting_threshold(config, window, mtu);
        if desired_threshold < current_threshold
            || (desired_threshold > current_threshold
                && self.in_flight_ack_frequency_frame.is_none())
        {
            return true;
        }
        let desired = self.candidate_max_ack_delay(rtt, config, peer_params);
        let error = (desired.as_secs_f32() / current_delay.as_secs_f32()) - 1.0;
        error.abs() > MAX_RTT_ERROR
    }

    /// Notifies the [`AckFrequencyState`] that a packet containing an ACK_FREQUENCY frame was sent
    pub(super) fn ack_frequency_sent(
        &mut self,
        pn: u64,
        requested_max_ack_delay: Duration,
        requested_ack_eliciting_threshold: VarInt,
    ) {
        self.in_flight_ack_frequency_frame = Some((
            pn,
            requested_max_ack_delay,
            requested_ack_eliciting_threshold,
        ));
    }

    /// Notifies the [`AckFrequencyState`] that a packet has been ACKed
    pub(super) fn on_acked(&mut self, space: SpaceId, pn: u64) {
        // ACK_FREQUENCY frames are only sent in application data space
        if space != SpaceId::Data {
            return;
        }
        match self.in_flight_ack_frequency_frame {
            Some((number, requested_max_ack_delay, requested_ack_eliciting_threshold))
                if number == pn =>
            {
                self.in_flight_ack_frequency_frame = None;
                self.peer_max_ack_delay = requested_max_ack_delay;
                self.peer_ack_eliciting_threshold = requested_ack_eliciting_threshold;
            }
            _ => {}
        }
    }

    /// Notifies the [`AckFrequencyState`] that a packet was declared lost
    ///
    /// The ACK_FREQUENCY frame it carried, if any, is no longer in flight, so the next call to
    /// [`AckFrequencyState::should_send_ack_frequency`] compares against what the peer acknowledged.
    pub(super) fn on_lost(&mut self, space: SpaceId, pn: u64) {
        if space == SpaceId::Data
            && self
                .in_flight_ack_frequency_frame
                .is_some_and(|(number, _, _)| number == pn)
        {
            self.in_flight_ack_frequency_frame = None;
        }
    }

    /// Notifies the [`AckFrequencyState`] that an ACK_FREQUENCY frame was received
    ///
    /// Updates the endpoint's params according to the payload of the ACK_FREQUENCY frame, or
    /// returns an error in case the requested `max_ack_delay` is invalid.
    ///
    /// Returns `true` if the frame was processed and `false` if it was ignored because of being
    /// stale.
    pub(super) fn ack_frequency_received(
        &mut self,
        frame: &AckFrequency,
        pending_acks: &mut PendingAcks,
    ) -> Result<bool, TransportError> {
        if self
            .last_ack_frequency_frame
            .is_some_and(|highest_sequence_nr| frame.sequence.into_inner() <= highest_sequence_nr)
        {
            return Ok(false);
        }

        self.last_ack_frequency_frame = Some(frame.sequence.into_inner());

        // Update max_ack_delay
        let max_ack_delay = Duration::from_micros(frame.request_max_ack_delay.into_inner());
        if max_ack_delay < TIMER_GRANULARITY {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "Requested Max Ack Delay in ACK_FREQUENCY frame is less than min_ack_delay",
            ));
        }
        self.max_ack_delay = max_ack_delay;

        // Update the rest of the params
        pending_acks.set_ack_frequency_params(frame);

        Ok(true)
    }
}

/// Maximum proportion difference between the most recently requested max ACK delay and the
/// currently desired one before a new request is sent, when the peer supports the ACK frequency
/// extension and an explicit max ACK delay is not configured.
const MAX_RTT_ERROR: f32 = 0.2;

/// Minimum value to request the peer set max ACK delay to when the peer supports the ACK frequency
/// extension and an explicit max ACK delay is not configured.
// Keep in sync with `AckFrequencyConfig::max_ack_delay` documentation
const MIN_AUTOMATIC_ACK_DELAY: Duration = Duration::from_millis(25);

/// Number of acknowledgements requested of the peer per congestion window, which bounds the
/// requested ack-eliciting threshold as in section 8.1 of draft-ietf-quic-ack-frequency-14
// Keep in sync with `AckFrequencyConfig::ack_eliciting_threshold` documentation
const ACKS_PER_WINDOW: u64 = 2;

/// The ack-eliciting threshold of a peer that has not received an ACK_FREQUENCY frame (RFC 9000
/// section 13.2.2: an ACK after at least every second ack-eliciting packet)
const DEFAULT_ACK_ELICITING_THRESHOLD: VarInt = VarInt(1);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Side;

    #[test]
    fn ack_eliciting_threshold_follows_the_window() {
        let mut config = AckFrequencyConfig::default();
        config.ack_eliciting_threshold(VarInt(9));
        for (window_packets, expected) in [(2, 0), (6, 2), (10, 4), (20, 9), (100, 9)] {
            let threshold = AckFrequencyState::candidate_ack_eliciting_threshold(
                &config,
                window_packets * 1200,
                1200,
            );
            assert_eq!(threshold, VarInt(expected), "{window_packets} packets");
        }
        let threshold = AckFrequencyState::candidate_ack_eliciting_threshold(
            &AckFrequencyConfig::default(),
            100 * 1200,
            1200,
        );
        assert_eq!(threshold, VarInt(1));
    }

    #[test]
    fn lower_threshold_is_sent_at_once_and_higher_after_the_ack() {
        let mut config = AckFrequencyConfig::default();
        config.ack_eliciting_threshold(VarInt(9));
        let params = TransportParameters::default();
        let rtt = Duration::from_millis(100);
        let mut state = AckFrequencyState::new(Duration::from_millis(25));
        let delay = state.candidate_max_ack_delay(rtt, &config, &params);
        state.next_sequence_number();
        state.ack_frequency_sent(0, delay, VarInt(4));
        let should_send = |state: &AckFrequencyState, packets: u64| -> bool {
            state.should_send_ack_frequency(rtt, packets * 1200, 1200, &config, &params)
        };
        assert!(!should_send(&state, 10), "the requested threshold");
        assert!(
            !should_send(&state, 40),
            "a higher threshold while a frame is in flight"
        );
        assert!(should_send(&state, 6), "a lower threshold");
        state.on_acked(SpaceId::Data, 0);
        assert!(should_send(&state, 40), "a higher threshold after the ACK");
        state.ack_frequency_sent(1, delay, VarInt(9));
        state.on_lost(SpaceId::Data, 1);
        assert!(should_send(&state, 40), "the threshold of a lost frame");
    }

    #[test]
    fn packets_of_other_spaces_leave_the_frame_in_flight() {
        let mut config = AckFrequencyConfig::default();
        config.ack_eliciting_threshold(VarInt(9));
        let params = TransportParameters::default();
        let rtt = Duration::from_millis(100);
        let mut state = AckFrequencyState::new(Duration::from_millis(25));
        let delay = state.candidate_max_ack_delay(rtt, &config, &params);
        state.next_sequence_number();
        state.ack_frequency_sent(0, delay, VarInt(4));
        let should_send = |state: &AckFrequencyState| -> bool {
            state.should_send_ack_frequency(rtt, 40 * 1200, 1200, &config, &params)
        };
        state.on_lost(SpaceId::Handshake, 0);
        assert!(!should_send(&state), "a lost handshake packet");
        state.on_acked(SpaceId::Initial, 0);
        assert!(!should_send(&state), "an acknowledged initial packet");
        state.on_acked(SpaceId::Data, 0);
        assert!(should_send(&state), "the acknowledged frame");
    }

    #[test]
    fn peer_min_ack_delay_can_exceed_rtt() {
        let params = TransportParameters {
            min_ack_delay: Some(100_000u32.into()),
            max_ack_delay: 100u32.into(),
            ..TransportParameters::default()
        };
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let params = TransportParameters::read(Side::Client, &mut encoded.as_slice())
            .expect("peer parameters must pass wire-level validation");
        let state = AckFrequencyState::new(Duration::from_millis(100));
        let delay = state.candidate_max_ack_delay(
            Duration::from_millis(5),
            &AckFrequencyConfig::default(),
            &params,
        );
        assert_eq!(delay, Duration::from_millis(100));
    }

    #[test]
    fn peer_min_ack_delay_can_exceed_rtt_with_large_max() {
        let params = TransportParameters {
            min_ack_delay: Some(100_000u32.into()),
            max_ack_delay: 200u32.into(),
            ..TransportParameters::default()
        };
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let params = TransportParameters::read(Side::Client, &mut encoded.as_slice())
            .expect("peer parameters must pass wire-level validation");
        let state = AckFrequencyState::new(Duration::from_millis(100));
        let delay = state.candidate_max_ack_delay(
            Duration::from_millis(5),
            &AckFrequencyConfig::default(),
            &params,
        );
        assert_eq!(delay, Duration::from_millis(100));
    }
}
