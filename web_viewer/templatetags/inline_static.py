"""
Template tag: {% inline_css 'css/style.css' %}

Usage in any template:
    {% load inline_static %}
    {% inline_css 'css/style.css' %}

Emits an inline <style> block containing the CSS file's full contents.
No external <link> tag → no 404s, no static-file serving required.
"""

from django import template
from django.contrib.staticfiles import finders
from django.utils.safestring import mark_safe

register = template.Library()
_css_cache = {}


# @register.simple_tag
# def inline_css(path):
#     if path in _css_cache:
#         return _css_cache[path]

#     filepath = finders.find(path)
#     if not filepath:
#         result = f'<!-- inline_css: "{path}" not found by staticfiles finders -->'
#         _css_cache[path] = result
#         return result

#     try:
#         with open(filepath, "r", encoding="utf-8") as f:
#             css = f.read()
#     except OSError as e:
#         result = f'<!-- inline_css: cannot read "{path}": {e} -->'
#         _css_cache[path] = result
#         return result

#     result = f"<style>\n{css}\n</style>"
#     _css_cache[path] = result
#     return result

@register.simple_tag
def inline_css(path):
    if path in _css_cache:
        return _css_cache[path]

    filepath = finders.find(path)
    if not filepath:
        result = mark_safe(f'<!-- inline_css: "{path}" not found by staticfiles finders -->')
        _css_cache[path] = result
        return result

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            css = f.read()
    except OSError as e:
        result = mark_safe(f'<!-- inline_css: cannot read "{path}": {e} -->')
        _css_cache[path] = result
        return result

    # Prevent accidental </style> inside CSS from breaking out of the tag
    css = css.replace("</style>", r"<\/style>")

    result = mark_safe(f"<style>\n{css}\n</style>")
    _css_cache[path] = result
    return result