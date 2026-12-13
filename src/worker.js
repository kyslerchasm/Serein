// Password hashing helper using Web Crypto API (PBKDF2)
async function hashPassword(password, saltHex = null) {
  const enc = new TextEncoder();
  const salt = saltHex
    ? new Uint8Array(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );

  const hashArray = Array.from(new Uint8Array(bits));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
  const outSaltHex = Array.from(salt).map(b => b.toString(16).padStart(2, "0")).join("");
  return `${outSaltHex}:${hashHex}`;
}

async function verifyPassword(password, storedHash) {
  const [saltHex] = (storedHash || "").split(":");
  if (!saltHex) return false;
  const check = await hashPassword(password, saltHex);
  return check === storedHash;
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...CORS_HEADERS,
    },
  });
}

if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { ...corsHeaders, "Content-Type": "application/json" }
      });

    try {
      // Health Check
      if (url.pathname === "/api/health" && request.method === "GET") {
        return json({ ok: true, app: "SEREIN" });
      }

      // 1. SIGN UP
      if (url.pathname === "/api/signup" && request.method === "POST") {
        const body = await request.json();
        const username = (body.username || "").trim().toLowerCase();
        const password = body.password || "";

        if (username.length < 3 || password.length < 4) {
          return json({ error: "Username or password is too short." }, 400);
        }

        const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?")
          .bind(username)
          .first();
        if (existing) {
          return json({ error: "That username is already taken." }, 409);
        }

        const passwordHash = await hashPassword(password);
        await env.DB.prepare(
          "INSERT INTO users (username, password_hash, profile_json, bingo_json) VALUES (?, ?, NULL, '[]')"
        )
          .bind(username, passwordHash)
          .run();

        return json({ ok: true, username });
      }

      // 2. LOG IN (Returns user profile, bingo, and all entries)
      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await request.json();
        const username = (body.username || "").trim().toLowerCase();
        const password = body.password || "";

        const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
          .bind(username)
          .first();

        if (!user || !(await verifyPassword(password, user.password_hash))) {
          return json({ error: "Invalid username or password." }, 401);
        }

        const { results } = await env.DB.prepare(
          "SELECT entry_date, entry_json FROM journal_entries WHERE user_id = ?"
        )
          .bind(user.id)
          .all();

        const entries = {};
        for (const row of results || []) {
          entries[row.entry_date] = JSON.parse(row.entry_json);
        }

        return json({
          ok: true,
          user: {
            username: user.username,
            profile: user.profile_json ? JSON.parse(user.profile_json) : null,
            bingo: user.bingo_json ? JSON.parse(user.bingo_json) : [],
            entries
          }
        });
      }

      // 3. SAVE PROFILE & BINGO
      if (url.pathname === "/api/user/meta" && request.method === "POST") {
        const body = await request.json();
        const username = (body.username || "").trim().toLowerCase();

        await env.DB.prepare(
          "UPDATE users SET profile_json = ?, bingo_json = ? WHERE username = ?"
        )
          .bind(
            body.profile ? JSON.stringify(body.profile) : null,
            JSON.stringify(body.bingo || []),
            username
          )
          .run();

        return json({ ok: true });
      }

      // 4. SAVE OR UPDATE A JOURNAL ENTRY BY DATE
      if (url.pathname === "/api/entry" && request.method === "POST") {
        const body = await request.json();
        const username = (body.username || "").trim().toLowerCase();
        const entryDate = body.date || "";
        const entryData = body.entry || {};

        const user = await env.DB.prepare("SELECT id FROM users WHERE username = ?")
          .bind(username)
          .first();
        if (!user) return json({ error: "User not found" }, 404);

        // Enforce permanent lock on the server side too
        const existing = await env.DB.prepare(
          "SELECT entry_json FROM journal_entries WHERE user_id = ? AND entry_date = ?"
        )
          .bind(user.id, entryDate)
          .first();

        if (existing) {
          const parsed = JSON.parse(existing.entry_json);
          if (parsed.locked) {
            return json({ error: "This entry is permanently sealed." }, 403);
          }
        }

        await env.DB.prepare(
          `INSERT INTO journal_entries (user_id, entry_date, entry_json, updated_at)
           VALUES (?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(user_id, entry_date)
           DO UPDATE SET entry_json = excluded.entry_json, updated_at = CURRENT_TIMESTAMP`
        )
          .bind(user.id, entryDate, JSON.stringify(entryData))
          .run();

        return json({ ok: true });
      }

      // 5. RESET JOURNAL DATA (Password verified)
      if (url.pathname === "/api/reset" && request.method === "POST") {
        const body = await request.json();
        const username = (body.username || "").trim().toLowerCase();
        const password = body.password || "";

        const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
          .bind(username)
          .first();

        if (!user || !(await verifyPassword(password, user.password_hash))) {
          return json({ error: "Incorrect password." }, 401);
        }

        await env.DB.prepare("DELETE FROM journal_entries WHERE user_id = ?")
          .bind(user.id)
          .run();
        await env.DB.prepare("UPDATE users SET bingo_json = '[]' WHERE id = ?")
          .bind(user.id)
          .run();

        return json({ ok: true });
      }

      return json({ error: "Not found" }, 404);
    } catch (err) {
      return json({ error: err.message || "Server error" }, 500);
    }
  }
};
