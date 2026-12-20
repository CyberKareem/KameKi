"""Who the deliverables are from, and what they look like.

The report layout is kameKi's; the identity on the cover is the assessor's.
Hardcoding one firm's logo, palette and address would mean every clone of
this repository emitted that firm's reports, which is both wrong and a
trademark problem, so the identity is configuration.

Point KAMEKI_BRANDING at a JSON file to override any of the values below:

    export KAMEKI_BRANDING=~/my-branding.json

    {
      "firm":          "Acme Security",
      "contact_email": "reports@acme.example",
      "logo":          "~/brand/acme-logo.png",
      "brand_dark":    "#101820",
      "brand_accent":  "#0066CC"
    }

Every key is optional. The defaults produce an unbranded report with no logo
and a neutral palette, which is the right output for someone who has just
cloned this and wants to see it work.

The logo is drawn on a light cover, so a mark with light-coloured lettering
needs a dark version. Transparency is honoured; a solid white background will
simply be invisible against the cover and is fine.
"""
import json
import os

DEFAULTS = {
    # No firm name and no address by default: an unbranded report should not
    # imply an author it does not have.
    'firm': '',
    'contact_email': '',
    'contact_lead': 'For questions or clarifications, please contact us at ',
    'logo': '',
    # A neutral, accessible pair. White on the accent is about 7:1, which
    # clears WCAG AA for the table headers it carries.
    'brand_dark': '#111318',
    'brand_accent': '#1F5FA8',
    # Severity colours are semantic rather than brand, so they are not
    # exposed: red and amber mean the same thing to every reader.
    'workbook_font': 'Segoe UI',
}


def _load():
    cfg = dict(DEFAULTS)
    path = os.environ.get('KAMEKI_BRANDING', '')
    if not path:
        return cfg
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        print(f'  KAMEKI_BRANDING set but not found: {path}')
        return cfg
    try:
        with open(path, encoding='utf-8') as fh:
            user = json.load(fh)
    except Exception as exc:
        print(f'  KAMEKI_BRANDING failed to load: {exc}')
        return cfg
    if isinstance(user, dict):
        for k, v in user.items():
            if k in cfg and isinstance(v, str):
                cfg[k] = v
    if cfg['logo']:
        cfg['logo'] = os.path.expanduser(cfg['logo'])
    return cfg


BRANDING = _load()

FIRM = BRANDING['firm']
CONTACT_EMAIL = BRANDING['contact_email']
CONTACT_LEAD = BRANDING['contact_lead']
LOGO = BRANDING['logo']
BRAND_DARK = BRANDING['brand_dark']
BRAND_ACCENT = BRANDING['brand_accent']
WORKBOOK_FONT = BRANDING['workbook_font']
