# Tableside

Live snooker on your phone: **https://sfxhewitt.github.io/tableside/**

The snooker twin of Cageside. It follows the World Snooker Tour event that's on, shot by shot, from the tour's own live scoring: the frame score, points, the break and who's at the table, balls and points left, snookers needed and the frame clock. It also shows the win chance for the frame and the match, live match stats, frame by frame, big moments, up next, results and the whole order of play. On a wide screen the match on now sits beside the results and order of play.

On an iPhone: open it in Safari, tap Share, then Add to Home Screen. The menu has:

- **TV delay**: tap the score your TV is showing and the page holds itself back to match, so it never spoils the telly.
- **Keep screen on**
- **Watch**: your own IPTV login (the same one as LUMEN), with BBC and TNT shortcuts. The login stays on the phone and only goes to your provider.
- **Alerts**: sessions starting, matches on, centuries, 147 on, maximums, deciders and results. Lock-screen alerts also go to the ntfy topic `tableside-snooker-m3q8tz`.

## How it's put together

- `docs/` is the site. `.github/workflows/pages.yml` copies it to the `gh-pages` branch, which GitHub Pages serves. It's plain HTML, CSS and JavaScript with no build step or backend; the World Snooker Tour's match list and live scoring service are read straight from the browser.
- **Win chance**: each player's frame-based rating (frames won against frames expected, K = 4) blended with the frames won in the match (alpha = 48). Fitted on 3,447 WST matches from June 2025; on 1,379 later matches it picked the winner 74% of the time from mid-match scores and was well calibrated. The frame being played is weighed by the lead against the points left, which is a rule of thumb rather than fitted. `tools/ratings.py` rebuilds `docs/ratings.json` every Monday.
- **Alerts**: `tools/alerts.py`, run by `.github/workflows/alerts.yml` every half hour. It leaves in seconds on days without snooker. Web Push needs the repo secret `TABLESIDE_VAPID_KEY` (the private half of the key in `docs/index.html`); ntfy works without it.

Tableside is an independent fan site, not made by or connected with the World Snooker Tour.
