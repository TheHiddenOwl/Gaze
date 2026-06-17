use crate::enricher::process::ProcessEnricher;
use crate::pipeline::normalizer::Normalizer;
use crate::pipeline::ring_buffer::RingBuffer;
use std::sync::Arc;

pub mod process;

pub struct Enricher {
    pub process: Arc<ProcessEnricher>,
    pub normalizer: Arc<Normalizer>,
    pub ring_buffer: Arc<RingBuffer>,
}
