const express = require("express");
const crypto = require("crypto");

const app = express();

// The Lojiq logo (white lettering, so it needs a dark background), for the page below.
app.get("/logo.png", (req, res) => {
  res.set("Cache-Control", "public, max-age=86400");
  res.sendFile(require("path").join(__dirname, "logo.png"));
});

const CLIENT_ID = process.env.SHOPIFY_CLIENT_ID;
const CLIENT_SECRET = process.env.SHOPIFY_CLIENT_SECRET;

function verifyHmac(query) {
  const { hmac, signature, ...params } = query;

  const message = Object.keys(params)
    .sort()
    .map((key) => `${key}=${Array.isArray(params[key]) ? params[key].join(",") : params[key]}`)
    .join("&");

  const generated = crypto
    .createHmac("sha256", CLIENT_SECRET)
    .update(message)
    .digest("hex");

  return crypto.timingSafeEqual(
    Buffer.from(generated, "utf8"),
    Buffer.from(hmac, "utf8")
  );
}

/*
  THIS list is what a store actually grants, not the one in the Partner
  dashboard.

  The dashboard says what the app MAY ask for. This string is what it DOES
  ask for, and Shopify grants exactly what is asked. So adding a scope there
  and reinstalling changes nothing: the install link built below still asks
  for the same thirteen, the store grants thirteen, and the token comes back
  with thirteen. That cost an afternoon of reinstalling and wondering.

  read_publications and write_publications are new. Without them a product
  can be created, priced and stocked and still be visible to nobody,
  because a product made through the API is published to no channel at all.

  Changing this list means every store has to install again to get a token
  that carries it. An existing token keeps the scopes it was born with,
  forever, and goes on working - which is exactly why this is easy to miss.
*/
const SCOPES = [
  "read_assigned_fulfillment_orders",
  "write_assigned_fulfillment_orders",
  "read_fulfillments",
  "write_fulfillments",
  "read_inventory",
  "write_inventory",
  "read_locations",
  "write_locations",
  "read_merchant_managed_fulfillment_orders",
  "write_merchant_managed_fulfillment_orders",
  "read_orders",
  "read_products",
  "write_products",
  "read_publications",
  "write_publications"
];

app.get("/shopify", (req, res) => {
  const shop = req.query.shop;

  if (!shop) return res.status(400).send("Missing shop");

  const scopes = SCOPES.join(",");

  const redirectUri = "https://shopify-api-onboarding.onrender.com/shopify/callback";

  const installUrl =
    `https://${shop}/admin/oauth/authorize` +
    `?client_id=${CLIENT_ID}` +
    `&scope=${encodeURIComponent(scopes)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}`;

  res.redirect(installUrl);
});

app.get("/shopify/callback", async (req, res) => {
  try {
    const { shop, code, hmac } = req.query;

    if (!shop || !code || !hmac) {
      return res.status(400).send("Missing shop, code or hmac");
    }

    if (!verifyHmac(req.query)) {
      return res.status(401).send("Invalid HMAC");
    }

    /*
      expiring=1: apps created from 01-12-2026 get no lasting token any more.
      The access token lives an hour; the refresh token is what matters.
      Put it in Merchants "Shopify Refresh Token" (with the app's Client ID
      and Secret) and the engine's shopify-tokens job keeps "Shopify Token"
      fresh from then on.
    */
    const tokenResponse = await fetch(`https://${shop}/admin/oauth/access_token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      },
      body: new URLSearchParams({
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        code,
        expiring: "1"
      }).toString()
    });

    const data = await tokenResponse.json();

    console.log("SHOP:", shop);
    console.log("CLIENT ID:", CLIENT_ID);
    console.log("ACCESS TOKEN:", data.access_token);
    console.log("REFRESH TOKEN:", data.refresh_token);
    console.log("EXPIRES IN (s):", data.expires_in, "- refresh token valid (s):", data.refresh_token_expires_in);
    console.log("SCOPES:", data.scope);

    /*
      Said out loud, because the failure this catches is silent otherwise.

      Shopify grants what was asked for, so a scope missing here means the
      version that was installed is not the one this code asks for - and the
      token still works for everything else, which is what makes it hard to
      spot.
    */
    // Shopify leaves read_x out when it grants write_x, so that counts too.
    const granted = String(data.scope || "").split(",");
    const missing = SCOPES.filter(
      (scope) => !granted.includes(scope) && !granted.includes(scope.replace(/^read_/, "write_"))
    );

    if (missing.length) {
      console.warn("LET OP - niet toegekend:", missing.join(", "));
    }

    if (!data.access_token) {
      console.error("NO ACCESS TOKEN:", JSON.stringify(data));
      return res.status(502).send(page(false));
    }

    res.send(page(true));
  } catch (error) {
    console.error(error);
    res.status(500).send(page(false));
  }
});

/*
  What the store sees after installing. Kept plain on purpose: no store name,
  no link - the store has no portal login yet at this point, we set that up.
*/
function page(ok) {
  const title = ok ? "Installation complete" : "Something went wrong";
  const text = ok
    ? "The Lojiq app is now connected to your store. You can close this page, we'll take it from here."
    : "The installation could not be finished. Please try again, or let us know and we'll sort it out.";
  const icon = ok
    ? '<path d="M7 12.5l3.2 3.2L17 9" />'
    : '<path d="M12 7.5v5.5" /><path d="M12 16.5h.01" />';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · Lojiq</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0e0e11; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #f2f2f5; }
  .card { background: #17171b; border: 1px solid #26262c; border-radius: 16px; box-shadow: 0 12px 40px rgba(0,0,0,.45); padding: 40px 40px 44px; max-width: 420px; margin: 24px; text-align: center; }
  .logo { display: block; width: 150px; height: auto; margin: 0 auto 36px; }
  .icon { width: 56px; height: 56px; border-radius: 50%; display: grid; place-items: center; margin: 0 auto 24px; background: ${ok ? "linear-gradient(180deg, #56b8fb, #4f63f2)" : "rgba(240,68,56,.16)"}; }
  .icon svg { width: 28px; height: 28px; fill: none; stroke: ${ok ? "#fff" : "#ff7a70"}; stroke-width: 2.6; stroke-linecap: round; stroke-linejoin: round; }
  h1 { font-size: 22px; margin: 0 0 12px; font-weight: 650; }
  p { font-size: 15px; line-height: 1.55; color: #9a9aa4; margin: 0; }
</style>
</head>
<body>
  <main class="card">
    <img class="logo" src="/logo.png" alt="Lojiq">
    <div class="icon"><svg viewBox="0 0 24 24" aria-hidden="true">${icon}</svg></div>
    <h1>${title}</h1>
    <p>${text}</p>
  </main>
</body>
</html>`;
}

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});
