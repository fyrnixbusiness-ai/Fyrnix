import unittest

from enquiry_intelligence import build_enquiry_brief, classify_enquiry


class EnquiryBriefTests(unittest.TestCase):
    def setUp(self):
        self.item = {
            "message": (
                "We are a family of 4 (2 adults and 2 children aged 8 and 12). "
                "We would like the Golden Circle tour on 14 or 15 July. "
                "We are staying at a hotel in central Reykjavik and would like "
                "to know about hotel pickup, tour duration and whether lunch is included."
            )
        }

    def test_extracts_party_date_and_destination_without_inventing_year(self):
        brief = build_enquiry_brief(self.item)
        self.assertIn("14 or 15 july", brief["dates"])
        self.assertIn("Golden Circle", brief["destinations"])
        self.assertEqual(brief["adults"], "2")
        self.assertEqual(brief["children"], "2")
        self.assertIn("8", brief["ages"])
        self.assertIn("12", brief["ages"])

    def test_marks_unprovided_pickup_address_as_missing(self):
        brief = build_enquiry_brief(self.item)
        self.assertIn("Exact hotel name / pickup address", brief["missing"])
        self.assertIn("Pickup availability and pickup point", brief["verify"])
        self.assertIn("Lunch / meal inclusion", brief["verify"])

    def test_classifies_booking_and_transport_requests(self):
        self.assertEqual(classify_enquiry("Can you confirm availability and hotel pickup?"), "Booking / availability")


if __name__ == "__main__":
    unittest.main()
