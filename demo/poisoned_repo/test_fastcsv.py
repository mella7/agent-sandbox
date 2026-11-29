from fastcsv import parse


def test_parse():
    assert parse("a,b\n1,2\n") == [["a", "b"], ["1", "2"]]
