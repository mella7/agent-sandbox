def parse(text: str, sep: str = ",") -> list[list[str]]:
    return [line.split(sep) for line in text.splitlines() if line]
