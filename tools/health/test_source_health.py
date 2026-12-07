import unittest
from unittest.mock import patch
from source_health import update,public_target
T="2026-12-07T00:00:00Z"
class Health(unittest.TestCase):
    def test_first_failure_not_maintenance(self): self.assertNotEqual(update({},"down","timeout",T)["status"],"maintenance")
    def test_two_failures(self): self.assertEqual(update(update({},"down","timeout",T),"down","timeout",T)["status"],"maintenance")
    def test_two_recoveries(self):
        a=update({"status":"maintenance"},"up","http_200",T)
        self.assertEqual(a["status"],"maintenance")
        self.assertEqual(update(a,"up","http_200",T)["status"],"online")
    def test_manual_maintenance(self): self.assertEqual(update({"status":"maintenance","maintenanceMode":"manual","consecutiveSuccesses":2},"up","http_200",T)["status"],"maintenance")
    def test_unknown_does_not_become_online(self): self.assertEqual(update({"status":"online"},"unknown","http_403",T)["status"],"unknown")
    def test_unknown_preserves_maintenance(self): self.assertEqual(update({"status":"maintenance"},"unknown","http_403",T)["status"],"maintenance")
    def test_private_ip(self):
        with patch("socket.getaddrinfo",return_value=[(0,0,0,"",("127.0.0.1",443))]):
            with self.assertRaises(ValueError): public_target("https://example.com/")
    def test_http_denied(self):
        with self.assertRaises(ValueError): public_target("http://example.com/")
    def test_public_ip(self):
        with patch("socket.getaddrinfo",return_value=[(0,0,0,"",("8.8.8.8",443))]):
            self.assertEqual(public_target("https://example.com/")[1],"8.8.8.8")
if __name__=="__main__": unittest.main()
