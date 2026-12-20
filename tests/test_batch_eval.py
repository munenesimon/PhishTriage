"""tools/batch_eval: offline measurement over a folder of messages."""
from tests.builders import make
from tools import batch_eval


def test_batch_eval_summarises_a_folder_and_counts_misses(tmp_path, capsys):
    (tmp_path / "a.eml").write_bytes(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hello")], body="hi"))
    (tmp_path / "b.eml").write_bytes(make([("From", "IT <x@y.example>"), ("Reply-To", "x@gmail.com"), ("To", "b@b.example"),
                                           ("Subject", "Mailbox")], body="Please verify your password now or your "
                                                                           "account will be suspended."))
    (tmp_path / "empty.eml").write_bytes(b"")
    out_csv = tmp_path / "r.csv"
    assert batch_eval.main([str(tmp_path), "--label", "phish", "--csv", str(out_csv)]) == 0
    text = capsys.readouterr().out
    assert "2 messages analysed" in text and "1 could not be read" in text and "Missed (low or inconclusive): 1 of 2" in text
    assert out_csv.read_text().splitlines()[0] == "file,band,score,confidence,rules,subject"
