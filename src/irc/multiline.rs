//! Outbound IRCv3 draft/multiline framing.

use bytes::Bytes;
use uuid::Uuid;

use super::{
    capabilities::{CapabilityStatus, CompatibilityCatalog},
    wire::{LineBudget, OutboundMessage, Tag, WireEncodeError, encode_with_label},
};

/// The server's advertised limits for one logical message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    bytes: usize,
    lines: usize,
}

impl Limits {
    pub(crate) fn negotiated(protocol: &CompatibilityCatalog) -> Option<Self> {
        let values = |feature: &str| {
            protocol.capabilities.values().find(|entry| {
                entry.status == CapabilityStatus::Negotiated && entry.feature == feature
            })
        };
        values("batch")?;
        Self::parse(values("multiline")?.value.as_deref()?)
    }

    fn parse(value: &str) -> Option<Self> {
        let mut bytes = None;
        let mut lines = None;
        for item in value.split(',') {
            match item.split_once('=') {
                Some(("max-bytes", n)) if bytes.is_none() => bytes = Some(n.parse().ok()?),
                Some(("max-lines", n)) if lines.is_none() => lines = Some(n.parse().ok()?),
                Some(("max-bytes" | "max-lines", _)) | None => return None,
                _ => {}
            }
        }
        Some(Self {
            bytes: bytes?,
            lines: lines.unwrap_or(usize::MAX),
        })
    }

    pub(crate) fn allows(self, text: &str, batch: &Batch) -> bool {
        text.len() <= self.bytes && batch.line_count() <= self.lines
    }
}

/// Payload lines to write together as one client-initiated batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    parts: Vec<(String, bool)>,
}

impl Batch {
    pub(crate) fn plan(
        text: &str,
        available: usize,
        max_parts: usize,
        limits: Limits,
    ) -> Option<Self> {
        if text.len() > limits.bytes || text.trim_matches('\n').is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for mut line in text.split('\n') {
            let mut concat = false;
            loop {
                if parts.len() >= max_parts.min(limits.lines) {
                    return None;
                }
                let mut end = available.min(line.len());
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                if end == 0 && !line.is_empty() {
                    return None;
                }
                parts.push((line[..end].to_owned(), concat));
                line = &line[end..];
                if line.is_empty() {
                    break;
                }
                concat = true;
            }
        }
        Some(Self { parts })
    }

    pub(crate) fn line_count(&self) -> usize {
        self.parts.len()
    }

    pub(crate) fn encode(
        &self,
        message: &OutboundMessage,
        label: Option<&str>,
        budget: LineBudget,
    ) -> Result<Vec<Bytes>, WireEncodeError> {
        let reference = Uuid::new_v4().simple().to_string();
        let mut open = OutboundMessage::new(
            "BATCH",
            vec![format!("+{reference}"), "draft/multiline".into()],
        );
        open.params.extend_from_slice(&message.params);
        open.tags.clone_from(&message.tags);
        let mut frames = Vec::with_capacity(self.parts.len() + 2);
        frames.push(encode_with_label(&open, label, budget)?);
        let tags = [
            Tag::new("batch", Some(reference.clone())),
            Tag::new("draft/multiline-concat", None),
        ];
        for (text, concat) in &self.parts {
            let part =
                OutboundMessage::new(&message.command, message.params.clone()).with_trailing(text);
            frames.push(part.encode_with_tags(budget, &tags[..=usize::from(*concat)])?);
        }
        let close = OutboundMessage::new("BATCH", vec![format!("-{reference}")]);
        frames.push(close.encode(budget)?);
        Ok(frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irc::wire::WireMessage;

    #[test]
    fn batch_owns_label_and_reply_and_preserves_every_line() {
        let text = "\nПривет\n\n🙂x\n";
        let limits = Limits::parse("max-bytes=32,max-lines=8").unwrap();
        let batch = Batch::plan(text, 4, 8, limits).unwrap();
        let message = OutboundMessage::new("PRIVMSG", vec!["#chat".into()])
            .with_trailing(text)
            .with_tag("+reply", Some("parent".into()));
        let lines: Vec<_> = batch
            .encode(&message, Some("cmd_a"), LineBudget::TRADITIONAL)
            .unwrap()
            .into_iter()
            .map(|frame| {
                assert!(frame.ends_with(b"\r\n"));
                WireMessage::parse(frame.slice(..frame.len() - 2)).unwrap()
            })
            .collect();
        let open = &lines[0];
        assert_eq!(open.command, "BATCH");
        assert_eq!(open.tag_value("label"), Some("cmd_a"));
        assert_eq!(open.tag_value("+reply"), Some("parent"));
        assert_eq!(open.params[1..], ["draft/multiline", "#chat"]);
        let id = open.params[0].strip_prefix('+').unwrap();
        assert!(id.bytes().all(|b| b.is_ascii_alphanumeric()));
        for part in &lines[1..lines.len() - 1] {
            assert_eq!(part.command, "PRIVMSG");
            assert_eq!(part.tag_value("batch"), Some(id));
            assert_eq!(part.tag_value("label"), None);
            assert_eq!(part.tag_value("+reply"), None);
            assert!(part.trailing.as_ref().unwrap().len() <= 4);
        }
        let close = lines.last().unwrap();
        assert_eq!(close.command, "BATCH");
        assert_eq!(close.params, [format!("-{id}")]);
        assert!(close.tags.is_empty());
        let logical = crate::irc::playback::logical_messages(&lines);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].trailing.as_deref(), Some(text));
    }

    #[test]
    fn limits_count_utf8_bytes_line_feeds_and_physical_continuations() {
        let limits = Limits::parse("max-lines=3,max-bytes=6").unwrap();
        assert!(Batch::plan("🙂x\n", 4, 3, limits).is_some());
        assert!(Batch::plan("🙂x\n", 4, 2, limits).is_none());
        assert!(Batch::plan("🙂x\ny", 4, 3, limits).is_none());
        assert!(Batch::plan("🙂", 3, 3, limits).is_none());
        assert!(Batch::plan("a\n\nb\n", 4, 4, limits).is_none());
        assert!(Batch::plan("\n\n", 4, 4, limits).is_none());
        assert!(Limits::parse("max-bytes=20").is_some());
        assert!(Limits::parse("max-lines=3").is_none());
        assert!(Limits::parse("max-bytes=20,max-lines=3,max-lines=5").is_none());
        assert!(Limits::parse("max-bytes=invalid").is_none());
    }

    #[test]
    fn framing_cannot_be_supplied_by_the_caller() {
        let limits = Limits::parse("max-bytes=64").unwrap();
        let batch = Batch::plan("ok", 8, 2, limits).unwrap();
        for tag in ["batch", "label", "draft/multiline-concat"] {
            let message = OutboundMessage::new("NOTICE", vec!["alice".into()])
                .with_trailing("ok")
                .with_tag(tag, Some("malicious".into()));
            assert!(matches!(
                batch.encode(&message, Some("L"), LineBudget::TRADITIONAL),
                Err(WireEncodeError::ReservedTag(_))
            ));
        }
    }
}
