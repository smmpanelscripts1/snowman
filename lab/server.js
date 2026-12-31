const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "public");
const HOST = "127.0.0.1";
const PORT = 8080;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
};

function send(res, status, headers, body) {
  res.writeHead(status, headers);
  res.end(body);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  let pathname = decodeURIComponent(url.pathname);
  if (pathname === "/") pathname = "/index.html";

  const headers = {
    Server: "nginx/1.24.0",
    "X-Powered-By": "PHP/8.2.12",
    "X-Pingback": `http://${HOST}:${PORT}/xmlrpc.php`,
    Link: '<http://127.0.0.1:8080/wp-json/>; rel="https://api.w.org/"',
    "X-Snowman-Lab": "wordpress-stack",
  };

  if (pathname === "/index.html") {
    headers["Set-Cookie"] = [
      "PHPSESSID=snowmanlab; Path=/; HttpOnly",
      "wordpress_test_cookie=WP Cookie check; Path=/",
      "woocommerce_items_in_cart=1; Path=/",
    ];
  }

  if (pathname === "/wp-json/") {
    return send(
      res,
      200,
      { ...headers, "Content-Type": "application/json; charset=utf-8" },
      JSON.stringify({
        name: "Snowman Lab",
        description: "Local fingerprint target",
        url: `http://${HOST}:${PORT}`,
        namespaces: ["wp/v2", "wc/v3"],
      })
    );
  }

  const filePath = path.normalize(path.join(ROOT, pathname));
  if (!filePath.startsWith(ROOT)) {
    return send(res, 403, headers, "forbidden");
  }

  fs.readFile(filePath, (err, data) => {
    if (err) {
      return send(res, 404, { ...headers, "Content-Type": "text/plain" }, "not found");
    }
    const ext = path.extname(filePath).toLowerCase();
    send(res, 200, { ...headers, "Content-Type": MIME[ext] || "application/octet-stream" }, data);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Snowman lab listening on http://${HOST}:${PORT}`);
});
