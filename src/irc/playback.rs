//! Logical IRC messages. The journal and command collectors still own every wire frame.

use std::collections::HashMap;

use super::wire::WireMessage;
use crate::config::GatewayLimits;

/// One step through possibly nested or interleaved multiline batches.
pub(crate) enum Frame {
    /// A frame outside a multiline batch.
    Single,
    /// Only the wire representation should be published for this frame.
    Fragment,
    /// The client cannot reconstruct this message within protocol and resource limits.
    Invalid,
    /// The batch closed. Its opening tags belong to this whole message.
    Complete(Box<WireMessage>),
}

struct Partial {
    message: WireMessage,
    parts: usize,
}

impl Partial {
    fn append(&mut self, line: &WireMessage, limits: &GatewayLimits) -> Option<()> {
        let concat = line
            .tags
            .iter()
            .any(|tag| tag.key == "draft/multiline-concat");
        let part = line.final_field(1)?;
        if !(line.command.eq_ignore_ascii_case("PRIVMSG")
            || line.command.eq_ignore_ascii_case("NOTICE"))
            || self.message.params.first() != line.params.first()
            || self.message.prefix != line.prefix
            || self.parts >= limits.max_message_parts
            || (concat && (self.parts == 0 || part.is_empty()))
        {
            return None;
        }
        if self.parts == 0 {
            self.message.command.clone_from(&line.command);
        } else if !line.command.eq_ignore_ascii_case(&self.message.command) {
            return None;
        }
        let text = self.message.trailing.get_or_insert_default();
        let newline = self.parts > 0 && !concat;
        if text.len() + usize::from(newline) + part.len() > limits.max_message_bytes {
            return None;
        }
        if newline {
            text.push('\n');
        }
        text.push_str(&part);
        self.parts += 1;
        Some(())
    }
}

/// Connection-local assembly, indexed by the direct batch rather than its outer label.
#[derive(Default)]
pub(crate) struct MultilineReader {
    // Keep an invalid batch as a tombstone until its end, never emit a partial tail.
    active: HashMap<String, Option<Partial>>,
}

impl MultilineReader {
    /// Feed a wire frame exactly once, in arrival order.
    pub(crate) fn feed(&mut self, line: &WireMessage, limits: &GatewayLimits) -> Frame {
        if line.command.eq_ignore_ascii_case("BATCH")
            && let Some(reference) = line.params.first()
        {
            if let Some(id) = reference.strip_prefix('-')
                && let Some(partial) = self.active.remove(id)
            {
                return match partial {
                    Some(partial) if partial.parts != 0 => {
                        Frame::Complete(Box::new(partial.message))
                    }
                    _ => Frame::Invalid,
                };
            }
            if let Some(id) = reference.strip_prefix('+')
                && line
                    .params
                    .get(1)
                    .is_some_and(|kind| matches!(kind.as_str(), "draft/multiline" | "multiline"))
                && let Some(target) = line.final_field(2)
            {
                if let Some(previous) = self.active.get_mut(id) {
                    *previous = None;
                } else if self.active.len() < limits.active_batches {
                    let mut message = line.clone();
                    message.params = vec![target];
                    message.trailing = None;
                    self.active
                        .insert(id.to_owned(), Some(Partial { message, parts: 0 }));
                } else {
                    return Frame::Invalid;
                }
                return Frame::Fragment;
            }
        }
        if let Some(id) = line.tag_value("batch")
            && let Some(slot) = self.active.get_mut(id)
        {
            if let Some(partial) = slot
                && partial.append(line, limits).is_none()
            {
                *slot = None;
            }
            return Frame::Fragment;
        }
        Frame::Single
    }
}

/// Extract whole messages for echo verification from a bounded collector.
pub(crate) fn logical_messages(replies: &[WireMessage]) -> Vec<WireMessage> {
    let mut reader = MultilineReader::default();
    // The collector already bounded these frames. Do not silently reapply
    // default limits to an operator who configured a larger message budget.
    let limits = GatewayLimits {
        max_message_bytes: usize::MAX,
        max_message_parts: replies.len(),
        active_batches: replies.len(),
        ..GatewayLimits::default()
    };
    replies
        .iter()
        .filter_map(|line| match reader.feed(line, &limits) {
            Frame::Complete(message) => Some(*message),
            Frame::Single if matches!(line.command.as_str(), "PRIVMSG" | "NOTICE" | "TAGMSG") => {
                Some(line.clone())
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> WireMessage {
        WireMessage::parse(value.to_owned().into()).unwrap()
    }

    #[test]
    fn a_nested_message_preserves_parent_whitespace_and_utf8() {
        let input = [
            "@label=a :s BATCH +h soju.im/search",
            "@batch=h;account=x;msgid=42;+draft/reply=17 :n!u@host BATCH +m draft/multiline #foo",
            "@batch=m :n!u@host PRIVMSG #foo :строка ",
            "@batch=m;draft/multiline-concat :n!u@host PRIVMSG #foo :🦀",
            "@batch=m :n!u@host PRIVMSG #foo :",
            "@batch=m :n!u@host PRIVMSG #foo :  code",
            "@batch=h :n!u@host BATCH -m",
            ":s BATCH -h",
        ]
        .map(parse);
        assert!(logical_messages(&input[..6]).is_empty());
        let result = logical_messages(&input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].trailing.as_deref(), Some("строка 🦀\n\n  code"));
        assert_eq!(result[0].tag_value("msgid"), Some("42"));
        assert_eq!(result[0].tag_value("+draft/reply"), Some("17"));
    }

    #[test]
    fn never_confirm_a_partial_or_mixed_batch() {
        for invalid in [
            "@batch=m :other PRIVMSG #t :x",
            "@batch=m :n PRIVMSG #other :x",
            "@batch=m :n NOTICE #t :x",
            "@batch=m;draft/multiline-concat :n PRIVMSG #t :",
        ] {
            let input = [
                ":n BATCH +m draft/multiline #t",
                "@batch=m :n PRIVMSG #t :ok",
                invalid,
                "@batch=m :n PRIVMSG #t :tail",
                ":n BATCH -m",
            ]
            .map(parse);
            assert!(logical_messages(&input).is_empty());
        }
    }
}
