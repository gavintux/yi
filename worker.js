// 允許呼叫此 Worker 的網域白名單（移除不安全的 http 線上網址與易偽造的 "null"）
const DEFAULT_ALLOWED_ORIGINS = [
    "https://yi.gavintux.workers.dev",
    "https://gavintux.github.io",
    "http://localhost:8000",
    "http://127.0.0.1:5500"
];

// 允許使用的低成本模型白名單（防止外部指定昂貴模型如 Pro 系列）
const DEFAULT_MODEL = "gemini-2.5-flash";
const ALLOWED_MODELS = new Set([
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite"
]);

// 成本與濫用防線上限
const MAX_REQUEST_BYTES = 64 * 1024; // 單次請求上限 64 KB（防巨量 input token）
const MAX_OUTPUT_TOKENS = 2048;      // 單次輸出上限（防巨量 output token）

function getAllowedOrigins(env) {
    const extra = typeof env?.EXTRA_ALLOWED_ORIGINS === "string"
        ? env.EXTRA_ALLOWED_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
    return extra.length > 0 ? [...DEFAULT_ALLOWED_ORIGINS, ...extra] : DEFAULT_ALLOWED_ORIGINS;
}

function getCorsHeaders(origin, allowedOrigins) {
    const headers = {
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Requested-With, X-App-Token",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin"
    };
    if (origin && allowedOrigins.includes(origin)) {
        headers["Access-Control-Allow-Origin"] = origin;
    }
    return headers;
}

function jsonResponse(payload, status, corsHeaders, extraHeaders = {}) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            ...corsHeaders,
            ...extraHeaders,
            "Content-Type": "application/json;charset=UTF-8"
        }
    });
}

// 使用 SHA-256 + timingSafeEqual 做常數時間金鑰比對
async function verifyAppToken(provided, expected) {
    const encoder = new TextEncoder();
    const [providedHash, expectedHash] = await Promise.all([
        crypto.subtle.digest("SHA-256", encoder.encode(provided)),
        crypto.subtle.digest("SHA-256", encoder.encode(expected))
    ]);
    return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const origin = request.headers.get("Origin") || "";
        const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
        const allowedOrigins = getAllowedOrigins(env);
        const corsHeaders = getCorsHeaders(origin, allowedOrigins);

        // 1. CORS 預檢請求
        if (request.method === "OPTIONS") {
            if (!origin || !allowedOrigins.includes(origin)) {
                return jsonResponse({ error: `Forbidden Origin: ${origin || "(missing)"}` }, 403, corsHeaders);
            }
            return new Response(null, { status: 204, headers: corsHeaders });
        }

        // 2. GET：靜態資源或健康檢查
        if (request.method === "GET") {
            const isHealthCheck = url.pathname === "/api/health" || url.searchParams.has("health");
            if (!isHealthCheck && env.ASSETS && typeof env.ASSETS.fetch === "function") {
                return env.ASSETS.fetch(request);
            }
            return jsonResponse(
                {
                    status: "ok",
                    service: "ZenLife I-Ching Cloudflare Worker Proxy",
                    pageUrl: "https://yi.gavintux.workers.dev/",
                    hasApiKeyConfigured: Boolean(env.GEMINI_API_KEY),
                    allowedModels: Array.from(ALLOWED_MODELS),
                    maxOutputTokens: MAX_OUTPUT_TOKENS,
                    rateLimitEnabled: Boolean(env.GEMINI_RATE_LIMITER)
                },
                200,
                corsHeaders
            );
        }

        // 3. 僅允許 POST 呼叫 Gemini
        if (request.method !== "POST") {
            return jsonResponse({ error: "Method Not Allowed" }, 405, corsHeaders);
        }

        // 4. 嚴格 Origin 驗證：必須攜帶 Origin 且位於白名單內（阻擋無 Origin 的 curl/腳本直打）
        if (!origin || !allowedOrigins.includes(origin)) {
            console.warn(JSON.stringify({ event: "blocked_origin", origin: origin || "(missing)", ip: clientIp }));
            return jsonResponse(
                { error: `Forbidden Origin: ${origin || "(missing)"}` },
                403,
                corsHeaders
            );
        }

        // 5. 選配自訂存取密鑰驗證（若在 Cloudflare Secret 設定 APP_TOKEN 即自動啟用）
        if (env.APP_TOKEN) {
            const providedToken = request.headers.get("X-App-Token") || "";
            const validToken = providedToken ? await verifyAppToken(providedToken, env.APP_TOKEN) : false;
            if (!validToken) {
                console.warn(JSON.stringify({ event: "blocked_token", origin, ip: clientIp }));
                return jsonResponse({ error: "Unauthorized" }, 401, corsHeaders);
            }
        }

        // 6. Cloudflare 原生頻率限制（每 IP 每分鐘限次，需搭配 wrangler.toml [[ratelimits]]）
        if (env.GEMINI_RATE_LIMITER && typeof env.GEMINI_RATE_LIMITER.limit === "function") {
            const { success } = await env.GEMINI_RATE_LIMITER.limit({ key: `ip:${clientIp}` });
            if (!success) {
                console.warn(JSON.stringify({ event: "rate_limited", origin, ip: clientIp }));
                return jsonResponse(
                    { error: "呼叫過於頻繁，請稍候 1 分鐘再試。" },
                    429,
                    corsHeaders,
                    { "Retry-After": "60" }
                );
            }
        }

        // 7. 檢查 GEMINI_API_KEY Secret
        if (!env.GEMINI_API_KEY) {
            return jsonResponse(
                { error: "尚未在 Cloudflare Worker 設定 GEMINI_API_KEY 環境變數。" },
                500,
                corsHeaders
            );
        }

        // 8. 檢查請求大小（防巨量 prompt 攻擊）
        const contentLength = Number(request.headers.get("Content-Length") || 0);
        if (contentLength > MAX_REQUEST_BYTES) {
            console.warn(JSON.stringify({ event: "payload_too_large", origin, ip: clientIp, contentLength }));
            return jsonResponse(
                { error: `請求內容過大，上限為 ${Math.floor(MAX_REQUEST_BYTES / 1024)} KB。` },
                413,
                corsHeaders
            );
        }

        try {
            const rawBody = await request.text();
            if (new TextEncoder().encode(rawBody).byteLength > MAX_REQUEST_BYTES) {
                console.warn(JSON.stringify({ event: "payload_too_large", origin, ip: clientIp }));
                return jsonResponse(
                    { error: `請求內容過大，上限為 ${Math.floor(MAX_REQUEST_BYTES / 1024)} KB。` },
                    413,
                    corsHeaders
                );
            }

            let body;
            try {
                body = JSON.parse(rawBody);
            } catch {
                return jsonResponse({ error: "無效的 JSON 請求內容。" }, 400, corsHeaders);
            }

            if (!body || typeof body !== "object" || Array.isArray(body)) {
                return jsonResponse({ error: "請求主體必須為 JSON 物件。" }, 400, corsHeaders);
            }

            // 9. 模型白名單驗證（防路徑注入與指定昂貴模型）
            const targetModel = String(url.searchParams.get("model") || body.model || DEFAULT_MODEL).trim();
            if (!ALLOWED_MODELS.has(targetModel)) {
                console.warn(JSON.stringify({ event: "blocked_model", origin, ip: clientIp, model: targetModel }));
                return jsonResponse(
                    { error: `不允許使用模型：${targetModel}。僅允許：${Array.from(ALLOWED_MODELS).join(", ")}` },
                    400,
                    corsHeaders
                );
            }

            // 10. 僅轉發安全欄位（排除可能額外計費的 tools 等欄位）並強制限制 maxOutputTokens
            const rawGenConfig =
                body.generationConfig && typeof body.generationConfig === "object" && !Array.isArray(body.generationConfig)
                    ? { ...body.generationConfig }
                    : {};
            const requestedMaxTokens = Number(rawGenConfig.maxOutputTokens);
            rawGenConfig.maxOutputTokens =
                Number.isFinite(requestedMaxTokens) && requestedMaxTokens > 0
                    ? Math.min(Math.floor(requestedMaxTokens), MAX_OUTPUT_TOKENS)
                    : MAX_OUTPUT_TOKENS;

            let geminiPayload;
            if (Array.isArray(body.contents) && body.contents.length > 0) {
                geminiPayload = {
                    contents: body.contents,
                    generationConfig: rawGenConfig
                };
            } else if (typeof body.prompt === "string" && body.prompt.trim().length > 0) {
                geminiPayload = {
                    contents: [{ parts: [{ text: body.prompt }] }],
                    generationConfig: rawGenConfig
                };
            } else {
                return jsonResponse({ error: "缺少有效的 contents 或 prompt 內容。" }, 400, corsHeaders);
            }

            if (body.systemInstruction && typeof body.systemInstruction === "object") {
                geminiPayload.systemInstruction = body.systemInstruction;
            }
            if (Array.isArray(body.safetySettings)) {
                geminiPayload.safetySettings = body.safetySettings;
            }

            // 11. 透過 x-goog-api-key 標頭傳遞金鑰（避免金鑰出現在 URL 中）
            const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${targetModel}:generateContent`;
            const geminiResp = await fetch(geminiUrl, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "x-goog-api-key": env.GEMINI_API_KEY
                },
                body: JSON.stringify(geminiPayload)
            });

            const data = await geminiResp.json();
            const usage = data?.usageMetadata;

            console.log(JSON.stringify({
                event: "gemini_call",
                origin,
                ip: clientIp,
                model: targetModel,
                status: geminiResp.status,
                promptTokens: usage?.promptTokenCount ?? null,
                outputTokens: usage?.candidatesTokenCount ?? null,
                totalTokens: usage?.totalTokenCount ?? null
            }));

            return jsonResponse(data, geminiResp.status, corsHeaders);
        } catch (err) {
            console.error(JSON.stringify({
                event: "worker_error",
                origin,
                ip: clientIp,
                error: err instanceof Error ? err.message : String(err)
            }));
            return jsonResponse(
                { error: "Internal Worker Error" },
                500,
                corsHeaders
            );
        }
    }
};
