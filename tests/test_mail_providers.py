import base64
import unittest
from unittest.mock import patch

import mail_providers as mail


class MailProviderTests(unittest.TestCase):
    def setUp(self):
        self.key = mail.Fernet.generate_key().decode("ascii")

    def test_google_authorization_url_requests_offline_mail_access(self):
        url = mail.build_authorization_url(
            "google", "client-id", "https://example.test/callback", "signed-state"
        )
        self.assertIn("accounts.google.com", url)
        self.assertIn("access_type=offline", url)
        self.assertIn("gmail.readonly", url)
        self.assertIn("gmail.send", url)
        self.assertIn("state=signed-state", url)

    def test_microsoft_authorization_uses_tenant_specific_endpoint(self):
        url = mail.build_authorization_url(
            "microsoft", "client-id", "https://example.test/callback", "state",
            tenant="organizations",
        )
        self.assertIn("login.microsoftonline.com/organizations/", url)
        self.assertIn("Mail.Read", url)
        self.assertIn("Mail.Send", url)

    def test_oauth_state_is_bound_to_company_user_and_provider(self):
        state = mail.create_oauth_state("test-secret", "company-1", "user-2", "google")
        payload = mail.verify_oauth_state("test-secret", state)
        self.assertEqual(payload, {
            "company_id": "company-1", "user_id": "user-2", "provider": "google"
        })

    def test_invalid_oauth_state_is_rejected(self):
        with self.assertRaises(mail.MailProviderError):
            mail.verify_oauth_state("test-secret", "tampered-state")

    def test_tokens_are_encrypted_and_decrypted(self):
        ciphertext = mail.encrypt_token("access-secret", self.key)
        self.assertNotEqual(ciphertext, "access-secret")
        self.assertEqual(mail.decrypt_token(ciphertext, self.key), "access-secret")

    def test_tokens_cannot_be_decrypted_with_another_key(self):
        ciphertext = mail.encrypt_token("access-secret", self.key)
        other_key = mail.Fernet.generate_key().decode("ascii")
        with self.assertRaises(mail.MailProviderError):
            mail.decrypt_token(ciphertext, other_key)

    @patch("mail_providers._request")
    def test_gmail_fetch_normalizes_message_and_preserves_thread_ids(self, request):
        body = base64.urlsafe_b64encode(b"Hello from customer").decode("ascii").rstrip("=")
        request.side_effect = [
            {"messages": [{"id": "message-1"}], "nextPageToken": "next"},
            {
                "id": "message-1", "threadId": "thread-9", "internalDate": "123",
                "snippet": "Hello", "payload": {
                    "headers": [
                        {"name": "From", "value": "customer@example.test"},
                        {"name": "To", "value": "team@example.test"},
                        {"name": "Subject", "value": "Tour question"},
                        {"name": "Message-ID", "value": "<m1@example.test>"},
                    ],
                    "mimeType": "text/plain", "body": {"data": body},
                },
            },
        ]
        result = mail.fetch_messages("google", "access-token")
        item = result["messages"][0]
        self.assertEqual(item["provider_message_id"], "message-1")
        self.assertEqual(item["provider_thread_id"], "thread-9")
        self.assertEqual(item["internet_message_id"], "<m1@example.test>")
        self.assertEqual(item["body"], "Hello from customer")
        self.assertEqual(result["next_page_token"], "next")

    @patch("mail_providers._request")
    def test_gmail_reply_uses_original_thread_and_message_headers(self, request):
        request.return_value = {"id": "sent-message"}
        result = mail.send_reply("google", "access-token", {
            "provider_message_id": "m1", "provider_thread_id": "t1",
            "internet_message_id": "<original@example.test>",
            "to": "customer@example.test", "subject": "Tour question",
        }, "Thanks for your message.")
        request.assert_called_once()
        args, kwargs = request.call_args
        payload = kwargs["data"]
        self.assertEqual(payload["threadId"], "t1")
        raw = base64.urlsafe_b64decode(payload["raw"] + "=" * (-len(payload["raw"]) % 4))
        self.assertIn(b"In-Reply-To: <original@example.test>", raw)
        self.assertIn(b"Subject: Re: Tour question", raw)
        self.assertEqual(result, {"id": "sent-message"})


if __name__ == "__main__":
    unittest.main()
