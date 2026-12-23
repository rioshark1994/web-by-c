/*
 * web-by-c: a small web app with a login page, written in plain C for Windows.
 *
 *   web.exe                  start the server on http://127.0.0.1:8080
 *   web.exe 9000             start the server on another port
 *   web.exe adduser <name>   create a user (asks for the password)
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

#define DEFAULT_PORT     8080
#define USERS_FILE       "users.txt"
#define MAX_REQUEST      16384
#define MAX_NAME         32
#define MIN_PASSWORD     8
#define MAX_PASSWORD     128
#define SALT_LEN         16
#define HASH_LEN         32
#define TOKEN_LEN        32
#define HASH_ITERATIONS  600000
#define MAX_SESSIONS     64
#define SESSION_SECONDS  (30 * 60)

typedef struct {
    char method[8];
    char path[256];
    char *headers;          /* header lines, NUL-terminated */
    char *body;             /* NUL-terminated */
} Request;

typedef struct {
    char token[TOKEN_LEN * 2 + 1];   /* empty string = free slot */
    char user[MAX_NAME + 1];
    time_t expires;
} Session;

static Session sessions[MAX_SESSIONS];
static CRITICAL_SECTION sessions_lock;

/* ---------- helpers ---------- */

static void to_hex(const unsigned char *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 15];
    }
    out[len * 2] = '\0';
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int from_hex(const char *in, unsigned char *out, size_t len)
{
    if (strlen(in) != len * 2) return 0;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_value(in[i * 2]), lo = hex_value(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)(hi << 4 | lo);
    }
    return 1;
}

static int random_bytes(unsigned char *out, ULONG len)
{
    return BCryptGenRandom(NULL, out, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

/* Compares without stopping at the first difference. */
static int same_bytes(const void *a, const void *b, size_t len)
{
    const volatile unsigned char *x = a, *y = b;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) diff |= x[i] ^ y[i];
    return diff == 0;
}

/* Names are limited to these characters, so they are safe in HTML and in users.txt. */
static int valid_name(const char *name)
{
    size_t len = strlen(name);
    if (len == 0 || len > MAX_NAME) return 0;
    return strspn(name, "abcdefghijklmnopqrstuvwxyz"
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == len;
}

/* ---------- users ---------- */

static int hash_password(const char *password, unsigned char *salt,
                         unsigned long iterations, unsigned char *out)
{
    BCRYPT_ALG_HANDLE alg;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
        return 0;
    NTSTATUS status = BCryptDeriveKeyPBKDF2(alg, (PUCHAR)password, (ULONG)strlen(password),
                                            salt, SALT_LEN, iterations, out, HASH_LEN, 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    return status == 0;
}

/* Each line of users.txt is name:iterations:salt:hash */
static int find_user(const char *name, unsigned long *iterations,
                     unsigned char *salt, unsigned char *hash)
{
    FILE *file = fopen(USERS_FILE, "r");
    if (!file) return 0;

    char line[256];
    int found = 0;
    while (!found && fgets(line, sizeof line, file)) {
        char user[MAX_NAME + 1], salt_hex[SALT_LEN * 2 + 1], hash_hex[HASH_LEN * 2 + 1];
        if (sscanf(line, "%32[^:]:%lu:%32[^:]:%64s", user, iterations, salt_hex, hash_hex) == 4
            && strcmp(user, name) == 0
            && *iterations > 0
            && from_hex(salt_hex, salt, SALT_LEN)
            && from_hex(hash_hex, hash, HASH_LEN))
            found = 1;
    }
    fclose(file);
    return found;
}

static int check_login(const char *name, const char *password)
{
    unsigned long iterations = HASH_ITERATIONS;
    unsigned char salt[SALT_LEN] = {0}, expected[HASH_LEN] = {0}, actual[HASH_LEN];

    int known = valid_name(name) && find_user(name, &iterations, salt, expected);
    if (!known) iterations = HASH_ITERATIONS;

    /* Hash even for unknown users, so timing does not reveal which names exist. */
    int hashed = hash_password(password, salt, iterations, actual);
    return hashed && same_bytes(actual, expected, HASH_LEN) && known;
}

static int read_password(const char *prompt, char *out, int size)
{
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    int console = GetConsoleMode(input, &mode);

    printf("%s", prompt);
    fflush(stdout);
    if (console) SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
    char *ok = fgets(out, size, stdin);
    if (console) SetConsoleMode(input, mode);
    printf("\n");

    if (!ok) return 0;
    out[strcspn(out, "\r\n")] = '\0';
    return 1;
}

static int add_user(const char *name)
{
    char password[MAX_PASSWORD + 3], again[MAX_PASSWORD + 3];
    unsigned char salt[SALT_LEN], hash[HASH_LEN];
    unsigned long iterations;

    if (!valid_name(name)) {
        fprintf(stderr, "Use 1-%d letters, digits, '_' or '-' for the name.\n", MAX_NAME);
        return 1;
    }
    if (find_user(name, &iterations, salt, hash)) {
        fprintf(stderr, "User '%s' already exists.\n", name);
        return 1;
    }
    if (!read_password("Password: ", password, sizeof password)
        || !read_password("Repeat password: ", again, sizeof again))
        return 1;

    size_t len = strlen(password);
    if (len < MIN_PASSWORD || len > MAX_PASSWORD) {
        fprintf(stderr, "The password must have %d-%d characters.\n", MIN_PASSWORD, MAX_PASSWORD);
        return 1;
    }
    for (size_t i = 0; i < len; i++) {
        if (password[i] < 32 || password[i] > 126) {
            fprintf(stderr, "Use only plain ASCII characters in the password.\n");
            return 1;
        }
    }
    if (strcmp(password, again) != 0) {
        fprintf(stderr, "The passwords do not match.\n");
        return 1;
    }

    if (!random_bytes(salt, SALT_LEN) || !hash_password(password, salt, HASH_ITERATIONS, hash)) {
        fprintf(stderr, "Could not hash the password.\n");
        return 1;
    }
    char salt_hex[SALT_LEN * 2 + 1], hash_hex[HASH_LEN * 2 + 1];
    to_hex(salt, SALT_LEN, salt_hex);
    to_hex(hash, HASH_LEN, hash_hex);

    FILE *file = fopen(USERS_FILE, "a");
    if (!file) {
        perror(USERS_FILE);
        return 1;
    }
    int written = fprintf(file, "%s:%d:%s:%s\n", name, HASH_ITERATIONS, salt_hex, hash_hex) > 0;
    if (fclose(file) != 0 || !written) {
        fprintf(stderr, "Could not write %s.\n", USERS_FILE);
        return 1;
    }
    printf("User '%s' created.\n", name);
    return 0;
}

/* ---------- sessions (kept in memory, so a restart signs everyone out) ---------- */

static int create_session(const char *user, char *token)
{
    unsigned char raw[TOKEN_LEN];
    if (!random_bytes(raw, TOKEN_LEN)) return 0;
    to_hex(raw, TOKEN_LEN, token);

    time_t now = time(NULL);
    EnterCriticalSection(&sessions_lock);
    /* Take a free or expired slot; if there is none, replace the oldest session. */
    Session *slot = &sessions[0];
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].token[0] || sessions[i].expires <= now) {
            slot = &sessions[i];
            break;
        }
        if (sessions[i].expires < slot->expires) slot = &sessions[i];
    }
    strcpy(slot->token, token);
    strcpy(slot->user, user);
    slot->expires = now + SESSION_SECONDS;
    LeaveCriticalSection(&sessions_lock);
    return 1;
}

/* Finds a live session. Copies its user name to `user`, or deletes it if `user` is NULL. */
static int use_session(const char *token, char *user)
{
    int found = 0;
    if (strlen(token) != TOKEN_LEN * 2) return 0;

    EnterCriticalSection(&sessions_lock);
    for (int i = 0; i < MAX_SESSIONS && !found; i++) {
        Session *s = &sessions[i];
        if (s->token[0] && s->expires > time(NULL)
            && same_bytes(s->token, token, TOKEN_LEN * 2)) {
            found = 1;
            if (user) strcpy(user, s->user);
            else s->token[0] = '\0';
        }
    }
    LeaveCriticalSection(&sessions_lock);
    return found;
}

/* ---------- HTTP ---------- */

static void send_all(SOCKET client, const char *data, size_t len)
{
    while (len > 0) {
        int sent = send(client, data, (int)len, 0);
        if (sent <= 0) return;
        data += sent;
        len -= (size_t)sent;
    }
}

/* `extra` holds additional header lines, each ending in \r\n. */
static void respond(SOCKET client, const char *status, const char *type,
                    const char *extra, const char *body)
{
    char head[1024];
    int len = snprintf(head, sizeof head,
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'\r\n"
        "%s\r\n",
        status, type, strlen(body), extra);
    if (len < 0 || len >= (int)sizeof head) return;
    send_all(client, head, (size_t)len);
    send_all(client, body, strlen(body));
}

static void redirect(SOCKET client, const char *location, const char *cookie)
{
    char extra[512];
    snprintf(extra, sizeof extra, "Location: %s\r\n%s", location, cookie);
    respond(client, "303 See Other", "text/plain", extra, "");
}

/* Sends a file, replacing the first {{value}} in it with `value`. */
static void send_file(SOCKET client, const char *status, const char *type,
                      const char *path, const char *value)
{
    static const char mark[] = "{{value}}";
    char text[16384], page[16384 + 256];

    FILE *file = fopen(path, "rb");
    if (!file) {
        respond(client, "500 Internal Server Error", "text/plain", "", "Page file is missing.\n");
        return;
    }
    text[fread(text, 1, sizeof text - 1, file)] = '\0';
    fclose(file);

    char *at = strstr(text, mark);
    if (at)
        snprintf(page, sizeof page, "%.*s%s%s", (int)(at - text), text, value,
                 at + sizeof mark - 1);
    else
        strcpy(page, text);
    respond(client, status, type, "", page);
}

/* Returns the value of a header (up to the end of its line), or NULL. */
static const char *find_header(const char *headers, const char *name)
{
    size_t len = strlen(name);
    for (const char *line = headers; line && *line; ) {
        if (_strnicmp(line, name, len) == 0 && line[len] == ':') {
            line += len + 1;
            return line + strspn(line, " \t");
        }
        line = strstr(line, "\r\n");
        if (line) line += 2;
    }
    return NULL;
}

static void get_session_token(const Request *req, char *out, size_t size)
{
    static const char key[] = "session=";
    const char *p = find_header(req->headers, "Cookie");
    out[0] = '\0';
    while (p && *p && *p != '\r') {
        size_t len = strcspn(p, ";\r");
        if (strncmp(p, key, sizeof key - 1) == 0) {
            snprintf(out, size, "%.*s", (int)(len - (sizeof key - 1)), p + sizeof key - 1);
            return;
        }
        p += len;
        p += strspn(p, "; ");
    }
}

/* Reads one URL-encoded form field. Returns 0 if it is missing, malformed or too long. */
static int get_field(const char *body, const char *name, char *out, size_t size)
{
    size_t name_len = strlen(name), n = 0;
    const char *p = body;
    while (strncmp(p, name, name_len) != 0 || p[name_len] != '=') {
        p = strchr(p, '&');
        if (!p) return 0;
        p++;
    }
    for (p += name_len + 1; *p && *p != '&'; p++) {
        int c = (unsigned char)*p;
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            int hi = hex_value(p[1]);
            int lo = hi < 0 ? -1 : hex_value(p[2]);
            if (lo < 0) return 0;
            c = hi << 4 | lo;
            p += 2;
        }
        if (c == 0 || n + 1 >= size) return 0;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return 1;
}

/* Reads a request into `buf`. Returns 0 if it is malformed, too large or incomplete. */
static int read_request(SOCKET client, char *buf, Request *req)
{
    size_t used = 0, body_len = 0;
    char *end = NULL;

    while (!end) {
        if (used >= MAX_REQUEST) return 0;
        int got = recv(client, buf + used, (int)(MAX_REQUEST - used), 0);
        if (got <= 0) return 0;
        used += (size_t)got;
        buf[used] = '\0';
        end = strstr(buf, "\r\n\r\n");
    }
    end[2] = '\0';                       /* keep the last header's \r\n */
    req->body = end + 4;

    char *line_end = strstr(buf, "\r\n");
    req->headers = line_end + 2;
    *line_end = '\0';
    if (sscanf(buf, "%7s %255s", req->method, req->path) != 2) return 0;
    req->path[strcspn(req->path, "?")] = '\0';

    const char *length = find_header(req->headers, "Content-Length");
    if (length) {
        body_len = strtoul(length, NULL, 10);
        if (body_len > MAX_REQUEST - (size_t)(req->body - buf)) return 0;
    }
    while (used < (size_t)(req->body - buf) + body_len) {
        int got = recv(client, buf + used, (int)(MAX_REQUEST - used), 0);
        if (got <= 0) return 0;
        used += (size_t)got;
    }
    req->body[body_len] = '\0';
    return 1;
}

/* ---------- routes ---------- */

static void handle_login(SOCKET client, const Request *req)
{
    char name[MAX_NAME + 1], password[MAX_PASSWORD + 1], token[TOKEN_LEN * 2 + 1], cookie[256];

    int ok = get_field(req->body, "username", name, sizeof name)
          && get_field(req->body, "password", password, sizeof password)
          && check_login(name, password);
    SecureZeroMemory(password, sizeof password);

    if (!ok) {
        send_file(client, "401 Unauthorized", "text/html", "public/login.html",
                  "<p class=\"error\" role=\"alert\">Wrong username or password.</p>");
        return;
    }
    if (!create_session(name, token)) {
        respond(client, "500 Internal Server Error", "text/plain", "", "Could not sign in.\n");
        return;
    }
    snprintf(cookie, sizeof cookie,
             "Set-Cookie: session=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict\r\n",
             token, SESSION_SECONDS);
    redirect(client, "/", cookie);
}

static void handle_request(SOCKET client, const Request *req)
{
    char token[TOKEN_LEN * 2 + 2], user[MAX_NAME + 1];
    get_session_token(req, token, sizeof token);
    int signed_in = use_session(token, user);
    int get = strcmp(req->method, "GET") == 0;
    int post = strcmp(req->method, "POST") == 0;

    if (get && strcmp(req->path, "/") == 0) {
        if (signed_in) send_file(client, "200 OK", "text/html", "public/home.html", user);
        else redirect(client, "/login", "");
    } else if (get && strcmp(req->path, "/login") == 0) {
        if (signed_in) redirect(client, "/", "");
        else send_file(client, "200 OK", "text/html", "public/login.html", "");
    } else if (post && strcmp(req->path, "/login") == 0) {
        handle_login(client, req);
    } else if (post && strcmp(req->path, "/logout") == 0) {
        use_session(token, NULL);
        redirect(client, "/login",
                 "Set-Cookie: session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict\r\n");
    } else if (get && strcmp(req->path, "/style.css") == 0) {
        send_file(client, "200 OK", "text/css", "public/style.css", "");
    } else {
        respond(client, "404 Not Found", "text/plain", "", "Not found.\n");
    }
}

/* One thread per connection, so an idle browser connection cannot block the others. */
static unsigned __stdcall serve_client(void *arg)
{
    SOCKET client = (SOCKET)(UINT_PTR)arg;
    DWORD timeout_ms = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof timeout_ms);
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout_ms, sizeof timeout_ms);

    char *buf = malloc(MAX_REQUEST + 1);
    if (buf) {
        Request req = {0};
        if (read_request(client, buf, &req)) handle_request(client, &req);
        else respond(client, "400 Bad Request", "text/plain", "", "Bad request.\n");
        SecureZeroMemory(buf, MAX_REQUEST + 1);
        free(buf);
    }
    shutdown(client, SD_SEND);
    closesocket(client);
    return 0;
}

static int run_server(int port)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "Could not start Winsock.\n");
        return 1;
    }
    InitializeCriticalSection(&sessions_lock);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);   /* this computer only */

    SOCKET server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    BOOL yes = TRUE;
    setsockopt(server, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes, sizeof yes);
    if (server == INVALID_SOCKET
        || bind(server, (struct sockaddr *)&addr, sizeof addr) != 0
        || listen(server, SOMAXCONN) != 0) {
        fprintf(stderr, "Could not listen on port %d (error %d). Is it already in use?\n",
                port, WSAGetLastError());
        return 1;
    }

    FILE *users = fopen(USERS_FILE, "r");
    if (users) fclose(users);
    else printf("There are no users yet. Create one with: web.exe adduser <name>\n");
    printf("Listening on http://127.0.0.1:%d  (Ctrl+C to stop)\n", port);
    fflush(stdout);

    for (;;) {
        SOCKET client = accept(server, NULL, NULL);
        if (client == INVALID_SOCKET) continue;
        HANDLE thread = (HANDLE)_beginthreadex(NULL, 0, serve_client,
                                               (void *)(UINT_PTR)client, 0, NULL);
        if (thread) CloseHandle(thread);
        else closesocket(client);
    }
}

int main(int argc, char **argv)
{
    /* Work from the folder of web.exe, where public/ and users.txt are. */
    wchar_t dir[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, dir, MAX_PATH);
    wchar_t *slash = len > 0 && len < MAX_PATH ? wcsrchr(dir, L'\\') : NULL;
    if (slash) {
        *slash = L'\0';
        SetCurrentDirectoryW(dir);
    }

    if (argc == 3 && strcmp(argv[1], "adduser") == 0) return add_user(argv[2]);

    int port = argc == 2 ? atoi(argv[1]) : DEFAULT_PORT;
    if (argc > 2 || port < 1 || port > 65535) {
        fprintf(stderr, "Usage: web.exe [port]\n       web.exe adduser <name>\n");
        return 1;
    }
    return run_server(port);
}
