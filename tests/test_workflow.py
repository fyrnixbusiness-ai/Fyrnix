import unittest

from app import apply_status_action


class WorkflowTransitionTests(unittest.TestCase):
    def test_opening_new_enquiry_starts_work(self):
        self.assertEqual(apply_status_action("new", "start_work"), "in_progress")

    def test_opening_an_existing_enquiry_does_not_reset_status(self):
        self.assertEqual(apply_status_action("approved", "start_work"), "approved")

    def test_saving_a_draft_does_not_approve_or_send(self):
        self.assertEqual(apply_status_action("in_progress", "save_draft"), "in_progress")
        self.assertEqual(apply_status_action("new", "save_draft"), "new")

    def test_approval_requires_a_draft(self):
        with self.assertRaises(ValueError):
            apply_status_action("in_progress", "approve", False)
        self.assertEqual(apply_status_action("in_progress", "approve", True), "approved")

    def test_approval_requires_in_progress(self):
        with self.assertRaises(ValueError):
            apply_status_action("new", "approve", True)
        with self.assertRaises(ValueError):
            apply_status_action("sent", "approve", True)

    def test_editing_an_approved_draft_revokes_approval(self):
        self.assertEqual(apply_status_action("approved", "edit_draft"), "in_progress")
        self.assertEqual(apply_status_action("in_progress", "edit_draft"), "in_progress")
        with self.assertRaises(ValueError):
            apply_status_action("sent", "edit_draft")
        with self.assertRaises(ValueError):
            apply_status_action("closed", "edit_draft")

    def test_sending_requires_approval(self):
        with self.assertRaises(ValueError):
            apply_status_action("in_progress", "send")
        self.assertEqual(apply_status_action("approved", "send"), "sent")

    def test_closing_is_a_separate_action(self):
        self.assertEqual(apply_status_action("sent", "close"), "closed")


if __name__ == "__main__":
    unittest.main()
