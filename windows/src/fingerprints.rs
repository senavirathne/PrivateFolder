//! The fingerprints saved at setup. The Mac app's key stops working when fingerprints are
//! added or removed; Windows offers no such key to apps, so the app compares lists instead.

use serde::{Deserialize, Serialize};

/// One enrolled finger: the reader that holds it and the finger's slot on that reader.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Enrollment {
    pub sensor: String,
    pub finger: u8,
}

/// Whether the enrolled fingers are the same as at setup, in any order.
pub fn unchanged(saved: &[Enrollment], current: &[Enrollment]) -> bool {
    sorted(saved) == sorted(current)
}

/// Whether `finger` was one of the fingers saved at setup.
pub fn is_saved(saved: &[Enrollment], finger: &Enrollment) -> bool {
    saved.contains(finger)
}

fn sorted(enrollments: &[Enrollment]) -> Vec<&Enrollment> {
    let mut list: Vec<_> = enrollments.iter().collect();
    list.sort();
    list.dedup();
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finger(sensor: &str, finger: u8) -> Enrollment {
        Enrollment { sensor: sensor.into(), finger }
    }

    #[test]
    fn same_fingers_in_another_order_are_unchanged() {
        let saved = [finger("reader", 1), finger("reader", 2)];
        let current = [finger("reader", 2), finger("reader", 1)];
        assert!(unchanged(&saved, &current));
    }

    #[test]
    fn an_added_finger_is_a_change() {
        let saved = [finger("reader", 1)];
        let current = [finger("reader", 1), finger("reader", 2)];
        assert!(!unchanged(&saved, &current));
    }

    #[test]
    fn a_removed_finger_is_a_change() {
        let saved = [finger("reader", 1), finger("reader", 2)];
        assert!(!unchanged(&saved, &[finger("reader", 1)]));
    }

    #[test]
    fn a_finger_on_another_reader_is_a_change() {
        assert!(!unchanged(&[finger("reader", 1)], &[finger("other reader", 1)]));
    }

    #[test]
    fn only_saved_fingers_count() {
        let saved = [finger("reader", 1)];
        assert!(is_saved(&saved, &finger("reader", 1)));
        assert!(!is_saved(&saved, &finger("reader", 2)));
    }
}
