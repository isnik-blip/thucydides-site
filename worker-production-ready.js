export default {
  async fetch(request, env, ctx) {

    const origin = request.headers.get("Origin");
    const allowedOrigins = [
      "https://thucydides.gr",
      "https://www.thucydides.gr"
    ];

    // Strict CORS validation
    if (!allowedOrigins.includes(origin)) {
      return new Response("Forbidden", { status: 403 });
    }

    const corsHeaders = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: corsHeaders,
      });
    }

    if (request.method !== "POST") {
      return new Response(
        JSON.stringify({
          success: false,
          message: "Method not allowed"
        }),
        {
          status: 405,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
          },
        }
      );
    }

    try {

      const ip =
        request.headers.get("CF-Connecting-IP") || "unknown";

      // Rate limiting
      const cache = caches.default;
      const cacheKey = new Request(`https://rate-limit/${ip}`);

      const cached = await cache.match(cacheKey);

      if (cached) {
        return new Response(
          JSON.stringify({
            success: false,
            message: "Πολύ πολλά αιτήματα. Παρακαλούμε δοκιμάστε ξανά σε λίγο."
          }),
          {
            status: 429,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      ctx.waitUntil(
        cache.put(
          cacheKey,
          new Response("1", {
            headers: {
              "Cache-Control": "max-age=30"
            }
          })
        )
      );

      const data = await request.json();

      // Validate payload
      if (
        typeof data !== "object" ||
        data === null
      ) {
        return new Response(
          JSON.stringify({
            success: false,
            message: "Invalid payload"
          }),
          {
            status: 400,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      // Honeypot anti-spam
      if (data.website) {
        return new Response(
          JSON.stringify({
            success: true
          }),
          {
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      const name = (data.name || "").trim();
      const email = (data.email || "").trim();
      const phone = (data.phone || "").trim();
      const message = (data.message || "").trim();

      // Required fields validation
      if (!name || !email || !message) {
        return new Response(
          JSON.stringify({
            success: false,
            message: "Παρακαλούμε συμπληρώστε όλα τα απαραίτητα πεδία."
          }),
          {
            status: 400,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      // Email validation
      const emailRegex =
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

      if (!emailRegex.test(email)) {
        return new Response(
          JSON.stringify({
            success: false,
            message: "Μη έγκυρη διεύθυνση email."
          }),
          {
            status: 400,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      // Message size limit
      if (message.length > 5000) {
        return new Response(
          JSON.stringify({
            success: false,
            message: "Το μήνυμα είναι πολύ μεγάλο (μέγιστο 5000 χαρακτήρες)."
          }),
          {
            status: 400,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      const body = `
Όνομα: ${name}

Email: ${email}

Τηλέφωνο: ${phone}

IP: ${ip}

Μήνυμα:
${message}
`;

      const payload = {
        personalizations: [
          {
            to: [
              {
                email: "info@thucydides.gr"
              }
            ]
          }
        ],
        from: {
          email: "info@thucydides.gr",
          name: "Thucydides Website"
        },
        reply_to: [
          {
            email: email
          }
        ],
        subject: "Νέο μήνυμα από το thucydides.gr",
        content: [
          {
            type: "text/plain",
            value: body
          }
        ]
      };

      const response = await fetch(
        "https://api.mailchannels.net/tx/v1/send",
        {
          method: "POST",
          headers: {
            "content-type": "application/json"
          },
          body: JSON.stringify(payload)
        }
      );

      if (!response.ok) {

        return new Response(
          JSON.stringify({
            success: false,
            message: "Σφάλμα κατά την αποστολή."
          }),
          {
            status: 500,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/json",
            },
          }
        );
      }

      return new Response(
        JSON.stringify({
          success: true
        }),
        {
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
          },
        }
      );

    } catch (err) {

      return new Response(
        JSON.stringify({
          success: false,
          message: "Internal Server Error"
        }),
        {
          status: 500,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
          },
        }
      );
    }
  },
};