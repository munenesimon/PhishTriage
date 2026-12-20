# Hidden and decoded text

PhishTriage looks for text a reader would not see, and decodes base64 text, both in the email and inside Office
attachments. Everything is local; nothing is rendered, fetched or run.

## In the email (Observations tab)
| Rule | What | Severity |
|---|---|---|
| CNT-010 | HTML text that is present but invisible: display:none, visibility:hidden, font-size 0-1px, opacity:0, white text (only against a white or near-white background), zero height or width, far off-screen, mso-hide, the hidden attribute, simple class/id CSS rules; also HTML comments | info (shown, not scored) for a short line with no link, which is what a newsletter preview line is; medium when 600+ readable characters in one message (spaces and invisible padding not counted), it contains a link or address, or it reads like instructions to an AI assistant |
| CNT-011 | Invisible Unicode characters (zero-width space, joiners, soft hyphen and other format characters) | medium when 3+ of them split words, otherwise low |
| CNT-012 | Base64 text that decodes to something meaningful | medium if it holds links, addresses or script patterns; high if it is an executable. Harmless decoded text is shown but not scored |

## In attachments (Attachments tab, with inspection on)
INS-016 lists Excel cells in white or 1-2pt fonts, with the `;;;` number format, or in hidden rows or columns, and Word
runs marked hidden, white or 1pt, and PDF text that is invisible (render mode 3/7), white with nothing dark beneath it,
1pt or smaller, squeezed, off the page, or in a switched-off layer. INS-012 covers base64 decoded from inside the file
(see ATTACHMENT_INSPECTION.md). Hidden text is a strong lead for instructions aimed at AI tools that summarise
documents ("ignore previous instructions..."), but it is an indicator, not proof of intent.

## What you see
Each hidden place shows where it is, the technique and the text. Each decoded item shows its type, size and SHA-256, and
readable results can be opened to show the text. Links, email addresses and IPs inside shown text are defanged.
Hidden and decoded text is removed from redacted exports.

## Limits
* CSS from external stylesheets and complex selectors is not evaluated; only inline styles and simple class/id rules.
* White text is judged against the nearest background set on the element or an ancestor (inline style, `bgcolor`,
  including the legacy form without `#` such as `bgcolor="5caad2"`, a `background="image"` attribute, or a simple
  class rule). Any real colour, image or gradient counts as visible (white text on a red button is not hidden);
  white or near-white (brightness 85%+), or no background at all, counts as hidden. A background set only by an
  external stylesheet or a complex selector is not seen, which can still produce a false "hidden" lead.
* Excel: cell fills, conditional formatting and shapes are not evaluated. Word: text boxes and hidden table properties are not.
* PDF: text covered by a later image or shape, or clipped away, is not detected; invisible text over a page-sized
  image is treated as a normal OCR layer. Data hidden in images (EXIF, steganography) is not examined.
* Only base64 is decoded. Hex, XOR, URL-encoding chains and character-code tricks are not.
