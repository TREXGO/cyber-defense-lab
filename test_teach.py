import unittest
from teach import parse_incidents, search, explain, quiz, daily, curriculum_list, next_module, daily_lesson
from mcp_server import handle, TOOLS
class TestTeach(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.inc=parse_incidents()
    def test_parse_many(self): self.assertGreaterEqual(len(self.inc),90)
    def test_fields(self):
        for i in self.inc: self.assertTrue(i["what"] and i["how"])
    def test_search(self): self.assertTrue(search(self.inc,"binance"))
    def test_explain(self): self.assertIn("Defensive checklist",explain(self.inc[0]))
    def test_quiz_deterministic(self): self.assertEqual(quiz(self.inc,42),quiz(self.inc,42))
    def test_daily(self): self.assertIsNotNone(daily(self.inc))
    def test_mcp_list(self):
        r=handle({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        self.assertEqual(len(r["result"]["tools"]),4)
    def test_mcp_call(self):
        r=handle({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_incident","arguments":{"term":"ransomware"}}})
        self.assertIn("content",r["result"])
    def test_curriculum(self):
        self.assertEqual(len(curriculum_list()),8)
        self.assertEqual(next_module([1,2])[0],"03")
        self.assertIsNone(next_module(range(1,9)))
        self.assertIn("Module 01",daily_lesson())
if __name__=="__main__": unittest.main()
