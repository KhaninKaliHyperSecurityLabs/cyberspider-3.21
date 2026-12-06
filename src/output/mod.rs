pub mod csv;
pub mod json;
pub mod text;

use crate::SpiderResult;
use anyhow::Result;

pub trait OutputFormatter {
    fn format(&self, result: &SpiderResult) -> Result<String>;
}
