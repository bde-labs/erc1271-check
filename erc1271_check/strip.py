def strip_code(text: str, lang: str) -> str:
    result = list(text)
    i = 0
    state = 'code'
    quote = ''
    while i < len(text):
        c = text[i]
        if state == 'code':
            if (lang == 'sol' and text[i:i + 2] == '//') or (lang == 'vy' and c == '#'):
                state = 'line'
            elif lang == 'sol' and text[i:i + 2] == '/*':
                result[i:i + 2] = '  '
                i += 2
                state = 'block'
                continue
            elif c in "\"'":
                quote = c * 3 if lang == 'vy' and text[i:i + 3] == c * 3 else c
                i += len(quote)
                state = 'string'
                continue
            else:
                i += 1
                continue
        if state == 'line':
            if c == '\n':
                state = 'code'
            else:
                result[i] = ' '
            i += 1
        elif state == 'block':
            if text[i:i + 2] == '*/':
                result[i:i + 2] = '  '
                i += 2
                state = 'code'
            else:
                if c != '\n':
                    result[i] = ' '
                i += 1
        elif state == 'string':
            if text[i:i + len(quote)] == quote:
                i += len(quote)
                state = 'code'
            elif c == '\n':
                i += 1
                if len(quote) == 1:
                    state = 'code'
            elif c == '\\':
                result[i] = ' '
                i += 1
                if i < len(text) and text[i] != '\n':
                    result[i] = ' '
                    i += 1
            else:
                result[i] = ' '
                i += 1
    return ''.join(result)
