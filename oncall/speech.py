"""Turn masked text into words that sound right when Twilio reads them aloud."""

import re

_TOKEN = re.compile(r"<(IP|USER|HOST|EMAIL)-(\d+)>")
_NAMES = {"IP": "address", "USER": "user", "HOST": "host", "EMAIL": "email"}
_ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = "_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()


def number_words(n: int) -> str:
    if n < 20:
        return _ONES[n]
    if n < 100:
        t, o = divmod(n, 10)
        return _TENS[t] + ("" if o == 0 else " " + _ONES[o])
    if n < 1000:
        h, r = divmod(n, 100)
        return _ONES[h] + " hundred" + ("" if r == 0 else " " + number_words(r))
    if n < 1_000_000:
        k, r = divmod(n, 1000)
        return number_words(k) + " thousand" + ("" if r == 0 else " " + number_words(r))
    return str(n)


def speak_tokens(text: str) -> str:
    """<IP-2> -> 'masked address two'. The caller never hears a raw value."""
    return _TOKEN.sub(lambda m: f"masked {_NAMES[m.group(1)]} {number_words(int(m.group(2)))}", text)


def alert_id_words(alert_id: str) -> str:
    """EV-A007 -> 'alert seven'."""
    m = re.search(r"(\d+)$", alert_id)
    return f"alert {number_words(int(m.group(1)))}" if m else alert_id


def clean_for_voice(text: str) -> str:
    """Strip markdown and symbols a speech engine would read badly."""
    text = speak_tokens(text)
    text = re.sub(r"[*_`#>|\[\]{}]", " ", text)
    text = text.replace("\\", " ").replace("&", " and ")
    return re.sub(r"\s+", " ", text).strip()
