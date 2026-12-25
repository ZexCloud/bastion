/* A Bastion plugin in plain C, without any library, to show what goes over the wire.
 * See docs/plugins.md. Build (clang with wasm-ld):
 *
 *   clang --target=wasm32 -nostdlib -Os -Wl,--no-entry -o hello.wasm hello.c
 *   bastion plugin add hello.wasm
 */
#define EXPORT(name) __attribute__((export_name(name)))
#define IMPORT(name) __attribute__((import_module("bastion"), import_name(name)))

typedef unsigned long long u64;

/* ask Bastion for something: JSON in, JSON out (address << 32 | length) */
IMPORT("call") u64 call(const char *text, unsigned len);

/* the manifest is a text anywhere in the file, behind this mark */
__attribute__((used)) static const char manifest[] =
    "BASTION-PLUGIN:{\"id\":\"c-hello\",\"name\":\"Hello from C\",\"icon\":\"C\","
    "\"version\":\"0.1.0\",\"api\":1,\"about\":\"a counter in plain C\"}";

static char in[65536]; /* what Bastion writes: events and answers */
static char out[1024];
static unsigned count;

static unsigned add(unsigned at, const char *s) {
  while (*s && at < sizeof out) out[at++] = *s++;
  return at;
}

static int has(const char *text, unsigned len, const char *word) {
  for (unsigned i = 0; i < len; i++) {
    unsigned k = 0;
    while (word[k] && i + k < len && text[i + k] == word[k]) k++;
    if (!word[k]) return 1;
  }
  return 0;
}

/* room for `len` bytes that Bastion will write */
EXPORT("bastion_alloc") char *alloc(unsigned len) { return len <= sizeof in ? in : 0; }

/* an event comes in, the new screen goes out */
EXPORT("bastion_handle") u64 handle(const char *event, unsigned len) {
  if (has(event, len, "\"event\":\"key\"") && has(event, len, "\"key\":\"a\"")) {
    count++;
    static const char say[] = "{\"call\":\"notify\",\"text\":\"counted\"}";
    call(say, sizeof say - 1);
  }
  char number[12];
  unsigned n = count, i = sizeof number - 1;
  number[i] = 0;
  do number[--i] = '0' + n % 10; while (n /= 10);

  unsigned at = add(0, "{\"title\":\"Hello from C\",\"blocks\":[{\"type\":\"text\",\"lines\":["
                       "[\"counted to \",{\"text\":\"");
  at = add(at, number + i);
  at = add(at, "\",\"color\":\"accent\",\"bold\":true}]]}],\"keys\":[[\"a\",\"count\"]]}");
  return (u64)(unsigned)out << 32 | at;
}
