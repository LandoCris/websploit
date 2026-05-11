

class fuzzy_format:
    def __init__(self):
        pass
    def _normalize_url(self, url):
            if isinstance(url, (list, tuple)):
                url = url[0] if url else ''
            if not isinstance(url, str) and hasattr(url, 'arg_list'):
                arg_list = getattr(url, 'arg_list')
                if isinstance(arg_list, (list, tuple)):
                    url = arg_list[0] if arg_list else ''
            if not isinstance(url, str) and hasattr(url, 'args'):
                url = getattr(url, 'args')
            if not isinstance(url, str):
                return ''
            return url.strip()