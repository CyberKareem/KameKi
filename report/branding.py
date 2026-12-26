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
      "logo":          "acme-logo.png",
      "brand_dark":    "#101820",
      "brand_accent":  "#0066CC"
    }

Every key is optional. The defaults produce an unbranded report with no logo
and a neutral palette, which is the right output for someone who has just
cloned this and wants to see it work.

"logo" may be relative, and then resolves against the directory holding the
branding file, so the two travel together. An absolute path and a leading ~
both still work.

branding/ is where a ready-made set may sit in the tree. Nothing there is a
default: it applies only when --branding or KAMEKI_BRANDING names it, and the
identity in it belongs to whoever put it there.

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
        cfg['logo'] = _resolve_logo(cfg['logo'], path)
    return cfg


def _resolve_logo(logo, branding_path):
    """Where the mark actually is, given where the branding file is.

    A branding file that sits beside its logo should name it relatively. The
    pair then survives being cloned to any path, and no absolute path out of
    one machine's home directory ends up in a file that may be shared.

    A relative name is resolved against the branding file's own directory and
    never against the working directory: kameki.sh runs this generator with
    ( cd "$REPORT_DIR" && python3 generate.py ... ), so the working directory
    during a run is the installation's report/ directory, which is neither
    where the operator was standing nor where the logo is.
    """
    logo = os.path.expanduser(logo)
    if not os.path.isabs(logo):
        logo = os.path.join(os.path.dirname(os.path.abspath(branding_path)),
                            logo)
    logo = os.path.normpath(logo)
    # isfile, not exists: a directory exists, passes an exists() guard, and
    # then fails inside ImageReader, which _logo() swallows -- so the mark
    # vanishes with the one message that would have explained it suppressed.
    if not os.path.isfile(logo):
        # The cover draws no logo it cannot find. Said nothing, a missing file
        # is indistinguishable from having chosen not to carry a mark, and the
        # operator discovers it by looking at a finished client PDF.
        print(f'  branding logo not found, the cover will carry none: {logo}')
    return logo


BRANDING = _load()

FIRM = BRANDING['firm']
CONTACT_EMAIL = BRANDING['contact_email']
CONTACT_LEAD = BRANDING['contact_lead']
LOGO = BRANDING['logo']
BRAND_DARK = BRANDING['brand_dark']
BRAND_ACCENT = BRANDING['brand_accent']
WORKBOOK_FONT = BRANDING['workbook_font']
