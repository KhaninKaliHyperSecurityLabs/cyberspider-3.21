//! Cyberpunk Diagonal Box System for CyberSpider
//!
//! Advanced diagonal box designs with | / \ // characters
//! Creating fully diagonal cyberpunk-style boxes

use colored::*;

use crate::theme;

// Evergreen palette (see `theme.rs`).
const BAMBOO: (u8, u8, u8) = (104, 190, 141); // wakatake
const PINE: (u8, u8, u8) = (2, 135, 96); // tokiwa-midori
const WASABI: (u8, u8, u8) = (168, 201, 127);
const MOON: (u8, u8, u8) = (234, 244, 252); // geppaku

#[derive(Debug)]
pub struct DiagonalBox;

impl DiagonalBox {
    /// Create a fully diagonal box with | / \ characters
    pub fn create_diagonal_box(
        width: usize,
        height: usize,
        title: Option<&str>,
        content: &[String],
    ) -> Vec<String> {
        let width = width.max(8);
        let height = height.max(2);
        let mut lines = Vec::new();

        // Top border with diagonal pattern
        let top_border = format!("/{}\\", "/\\".repeat(width / 2));
        lines.push(
            top_border
                .truecolor(BAMBOO.0, BAMBOO.1, BAMBOO.2)
                .to_string(),
        );

        // Title line if provided
        if let Some(title_text) = title {
            let title_len = title_text.chars().count();
            if title_len <= width.saturating_sub(4) {
                let padding = (width.saturating_sub(2).saturating_sub(title_len)) / 2;
                let title_line = format!(
                    "|{}{}{}|",
                    " ".repeat(padding),
                    title_text.truecolor(MOON.0, MOON.1, MOON.2).bold(),
                    " ".repeat(
                        width
                            .saturating_sub(2)
                            .saturating_sub(padding)
                            .saturating_sub(title_len)
                    )
                );
                lines.push(title_line.to_string());
            } else {
                let truncated = theme::truncate(title_text, width.saturating_sub(4));
                let title_line =
                    format!("| {} |", truncated.truecolor(MOON.0, MOON.1, MOON.2).bold());
                lines.push(title_line.to_string());
            }
        }

        // Content lines with diagonal borders
        for line in content {
            let line_len = line.chars().count();
            if line_len <= width.saturating_sub(4) {
                let padding = width.saturating_sub(2).saturating_sub(line_len);
                let content_line = format!(
                    "|{}{}{}|",
                    " ".repeat(2),
                    line.truecolor(BAMBOO.0, BAMBOO.1, BAMBOO.2),
                    " ".repeat(padding.saturating_sub(2))
                );
                lines.push(content_line.to_string());
            } else {
                let truncated = theme::truncate(line, width.saturating_sub(4));
                let content_line =
                    format!("| {} |", truncated.truecolor(BAMBOO.0, BAMBOO.1, BAMBOO.2));
                lines.push(content_line.to_string());
            }
        }

        // Fill empty space if needed
        let current_height = lines.len();
        if current_height < height.saturating_sub(1) {
            for _ in 0..height.saturating_sub(1).saturating_sub(current_height) {
                let empty_line = format!("|{}|", " ".repeat(width.saturating_sub(2)));
                lines.push(empty_line);
            }
        }

        // Bottom border with diagonal pattern
        let bottom_border = format!("\\{}/", "\\/".repeat(width / 2));
        lines.push(
            bottom_border
                .truecolor(BAMBOO.0, BAMBOO.1, BAMBOO.2)
                .to_string(),
        );

        lines
    }

    /// Create a double diagonal box with enhanced pattern
    pub fn create_double_diagonal_box(
        width: usize,
        height: usize,
        title: Option<&str>,
        content: &[String],
    ) -> Vec<String> {
        let width = width.max(8);
        let height = height.max(2);
        let mut lines = Vec::new();

        // Enhanced top border with double diagonal
        let top_border = format!("//{}\\\\", "//".repeat(width / 3));
        lines.push(
            top_border
                .truecolor(WASABI.0, WASABI.1, WASABI.2)
                .to_string(),
        );

        // Title line
        if let Some(title_text) = title {
            let title_len = title_text.chars().count();
            if title_len <= width.saturating_sub(4) {
                let padding = (width.saturating_sub(2).saturating_sub(title_len)) / 2;
                let title_line = format!(
                    "||{}{}{}||",
                    " ".repeat(padding),
                    title_text.truecolor(WASABI.0, WASABI.1, WASABI.2).bold(),
                    " ".repeat(
                        width
                            .saturating_sub(2)
                            .saturating_sub(padding)
                            .saturating_sub(title_len)
                    )
                );
                lines.push(title_line.to_string());
            }
        }

        // Content lines with double borders
        for line in content {
            let line_len = line.chars().count();
            if line_len <= width.saturating_sub(6) {
                let padding = width.saturating_sub(4).saturating_sub(line_len);
                let content_line = format!(
                    "|| {}{}{} ||",
                    " ".repeat(1),
                    line.truecolor(MOON.0, MOON.1, MOON.2),
                    " ".repeat(padding.saturating_sub(1))
                );
                lines.push(content_line.to_string());
            }
        }

        // Fill empty space
        let current_height = lines.len();
        if current_height < height.saturating_sub(1) {
            for _ in 0..height.saturating_sub(1).saturating_sub(current_height) {
                let empty_line = format!("||{}||", " ".repeat(width.saturating_sub(4)));
                lines.push(empty_line.to_string());
            }
        }

        // Enhanced bottom border
        let bottom_border = format!("\\\\{}//", "\\\\".repeat(width / 3));
        lines.push(
            bottom_border
                .truecolor(WASABI.0, WASABI.1, WASABI.2)
                .to_string(),
        );

        lines
    }

    /// Create a zigzag diagonal box
    pub fn create_zigzag_box(
        width: usize,
        height: usize,
        title: Option<&str>,
        content: &[String],
    ) -> Vec<String> {
        let width = width.max(8);
        let height = height.max(2);
        let mut lines = Vec::new();

        // Zigzag top border
        let mut top_border = String::new();
        for i in 0..width {
            if i % 4 == 0 || i % 4 == 1 {
                top_border.push('/');
            } else {
                top_border.push('\\');
            }
        }
        lines.push(top_border.truecolor(PINE.0, PINE.1, PINE.2).to_string());

        // Title line
        if let Some(title_text) = title {
            let title_len = title_text.chars().count();
            if title_len <= width.saturating_sub(4) {
                let padding = (width.saturating_sub(2).saturating_sub(title_len)) / 2;
                let title_line = format!(
                    "|{}{}{}|",
                    " ".repeat(padding),
                    title_text.truecolor(PINE.0, PINE.1, PINE.2).bold(),
                    " ".repeat(
                        width
                            .saturating_sub(2)
                            .saturating_sub(padding)
                            .saturating_sub(title_len)
                    )
                );
                lines.push(title_line.to_string());
            }
        }

        // Content lines
        for line in content {
            let line_len = line.chars().count();
            if line_len <= width.saturating_sub(4) {
                let padding = width.saturating_sub(2).saturating_sub(line_len);
                let content_line = format!(
                    "|{}{}{}|",
                    " ".repeat(2),
                    line.truecolor(BAMBOO.0, BAMBOO.1, BAMBOO.2),
                    " ".repeat(padding.saturating_sub(2))
                );
                lines.push(content_line.to_string());
            }
        }

        // Fill empty space
        let current_height = lines.len();
        if current_height < height.saturating_sub(1) {
            for _ in 0..height.saturating_sub(1).saturating_sub(current_height) {
                let empty_line = format!("|{}|", " ".repeat(width.saturating_sub(2)));
                lines.push(empty_line);
            }
        }

        // Zigzag bottom border (reverse pattern)
        let mut bottom_border = String::new();
        for i in 0..width {
            if i % 4 == 2 || i % 4 == 3 {
                bottom_border.push('/');
            } else {
                bottom_border.push('\\');
            }
        }
        lines.push(bottom_border.truecolor(PINE.0, PINE.1, PINE.2).to_string());

        lines
    }

    /// Create a mixed diagonal box with | / \ // patterns
    pub fn create_mixed_diagonal_box(
        width: usize,
        height: usize,
        title: Option<&str>,
        content: &[String],
    ) -> Vec<String> {
        let width = width.max(8);
        let height = height.max(2);
        let mut lines = Vec::new();

        // Mixed pattern top border
        let top_border = format!(" {}", "_".repeat(width.saturating_sub(2)));
        lines.push(top_border.truecolor(PINE.0, PINE.1, PINE.2).to_string());

        // Title line
        if let Some(title_text) = title {
            let title_len = title_text.chars().count();
            if title_len <= width.saturating_sub(4) {
                let padding = (width.saturating_sub(2).saturating_sub(title_len)) / 2;
                let title_line = format!(
                    " {}{}{} ",
                    " ".repeat(padding),
                    title_text.truecolor(PINE.0, PINE.1, PINE.2).bold(),
                    " ".repeat(
                        width
                            .saturating_sub(2)
                            .saturating_sub(padding)
                            .saturating_sub(title_len)
                    )
                );
                lines.push(title_line.to_string());
            }
        }

        // Content lines with mixed borders
        for line in content {
            let line_len = line.chars().count();
            if line_len <= width.saturating_sub(6) {
                let padding = width.saturating_sub(4).saturating_sub(line_len);
                let content_line = format!(
                    "|/{}{}{}\\|",
                    " ".repeat(1),
                    line.truecolor(MOON.0, MOON.1, MOON.2),
                    " ".repeat(padding.saturating_sub(1))
                );
                lines.push(content_line.to_string());
            }
        }

        // Fill empty space
        let current_height = lines.len();
        if current_height < height.saturating_sub(1) {
            for _ in 0..height.saturating_sub(1).saturating_sub(current_height) {
                let empty_line = format!(" {}", " ".repeat(width.saturating_sub(2)));
                lines.push(empty_line);
            }
        }

        // Mixed pattern bottom border
        let bottom_border = format!(" {}", "_".repeat(width.saturating_sub(2)));
        lines.push(bottom_border.truecolor(PINE.0, PINE.1, PINE.2).to_string());

        lines
    }

    /// Create a compact, aligned statistics box with an Evergreen gradient.
    pub fn create_diagonal_stats_box(stats: &[(&str, &str)]) -> Vec<String> {
        let label_width = stats
            .iter()
            .map(|(label, _)| label.chars().count())
            .max()
            .unwrap_or(0);
        let value_width = stats
            .iter()
            .map(|(_, value)| value.chars().count())
            .max()
            .unwrap_or(1)
            .max(1);
        let title = "CYBERSPIDER STATISTICS";
        let content_width = label_width + value_width + 5;
        let inner_width = content_width.max(title.chars().count() + 2);
        let border = "─".repeat(inner_width);

        let mut lines = Vec::new();
        lines.push(theme::paint(
            &format!("┌{}┐", border),
            theme::EVERGREEN_LOGO,
        ));

        let title_space = inner_width.saturating_sub(title.chars().count());
        let left = title_space / 2;
        let right = title_space - left;
        lines.push(theme::paint(
            &format!("│{}{}{}│", " ".repeat(left), title, " ".repeat(right)),
            theme::EVERGREEN_INFO,
        ));

        for (label, value) in stats {
            let label_text = format!("{}:", label);
            let label_field = format!(" {:<width$}  ", label_text, width = label_width + 1);
            let value_field = format!("{:>width$} ", value, width = value_width);
            let padding = " ".repeat(inner_width.saturating_sub(content_width));
            lines.push(format!(
                "{}{}{}{}{}",
                theme::paint_solid("│", theme::TOKIWA_MIDORI),
                theme::paint(
                    &label_field,
                    &[theme::TOKIWA, theme::TOKIWA_MIDORI, theme::WAKATAKE]
                ),
                theme::paint(
                    &value_field,
                    &[theme::WAKATAKE, theme::WASABI, theme::GEPPAKU]
                ),
                padding,
                theme::paint_solid("│", theme::TOKIWA_MIDORI),
            ));
        }

        lines.push(theme::paint(
            &format!("└{}┘", border),
            theme::EVERGREEN_LOGO,
        ));
        lines
    }

    /// Create a diagonal error box
    pub fn create_diagonal_error_box(message: &str) -> Vec<String> {
        let title = "SYSTEM ERROR";
        let content = vec![message.to_string()];
        Self::create_zigzag_box(60, 5, Some(title), &content)
    }

    /// Create a diagonal success box
    pub fn create_diagonal_success_box(message: &str) -> Vec<String> {
        let title = "OPERATION COMPLETE";
        let content = vec![message.to_string()];
        Self::create_double_diagonal_box(50, 5, Some(title), &content)
    }

    /// Create a diagonal warning box
    pub fn create_diagonal_warning_box(message: &str) -> Vec<String> {
        let title = "SYSTEM WARNING";
        let content = vec![message.to_string()];
        Self::create_diagonal_box(50, 5, Some(title), &content)
    }
}

/// Diagonal box styles
#[derive(Debug, Clone, Copy)]
pub enum DiagonalBoxStyle {
    Simple, // Simple | / \ pattern
    Double, // Double // \\ pattern
    Zigzag, // Zigzag pattern
    Mixed,  // Mixed | / \ // pattern
}

/// Convenience functions for quick diagonal box creation
pub mod convenience {
    use super::*;

    /// Quick stats display with diagonal box
    pub fn quick_diagonal_stats(
        total_requests: usize,
        successful: usize,
        failed: usize,
        urls: usize,
    ) {
        let total_str = total_requests.to_string();
        let success_str = successful.to_string();
        let failed_str = failed.to_string();
        let urls_str = urls.to_string();

        let stats = vec![
            ("Total Requests", total_str.as_str()),
            ("Successful", success_str.as_str()),
            ("Failed", failed_str.as_str()),
            ("URLs Discovered", urls_str.as_str()),
        ];

        let box_lines = DiagonalBox::create_diagonal_stats_box(&stats);
        for line in box_lines {
            println!("{}", line);
        }
    }

    /// Quick error display with diagonal box
    pub fn quick_diagonal_error(message: &str) {
        let box_lines = DiagonalBox::create_diagonal_error_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }

    /// Quick success display with diagonal box
    pub fn quick_diagonal_success(message: &str) {
        let box_lines = DiagonalBox::create_diagonal_success_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }

    /// Quick warning display with diagonal box
    pub fn quick_diagonal_warning(message: &str) {
        let box_lines = DiagonalBox::create_diagonal_warning_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }
}
