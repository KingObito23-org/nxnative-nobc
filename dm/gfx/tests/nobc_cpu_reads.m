// Where a GPU without BC makes the CPU read a BC texture's blocks:
// 1. a buffer → texture copy (copy_b2t) converts them while the copy is encoded, so a GPU write to the source queued before it (an update, a copy or a texture → buffer copy of the same
//    submission, or one of an earlier submission still running) must have landed by then, also when a sparse mapping gives the source a second address and the write used the other one;
// 2. first use in a CPU_NO_ACCESS pool (tex_init_fill) looks for NaN in float storage, but a BC6H texture's storage holds blocks, not the halves of the RGBA16F texture it is kept in.
// Every result is read back from the host texture and compared with the CPU's conversion of the blocks. Forced no-BC inside. Not in `make run`. Run by hand: ./nobc_cpu_reads
#define nvn_game_fps nvn_game_fps_mtl_default
#include "../nvn/nvn_mtl.m"
#undef nvn_game_fps
#define g_ft g_ft_hle
#include "../nvn/hle_nvn.c"
#undef g_ft
uint64_t g_t0_ns;
void *front_metal_layer(void) { return NULL; }
module_t *module_of(const void *p) { (void)p; return NULL; }
module_t *g_mod; int g_nmod;
void svc_thread_dump(void) {}
uint64_t now_ns(void) { return bp_now(); }
static int checks, failed;
static const char *g_case = "";
#define CHECK(c, what) do { checks++; if (!(c)) { failed++; printf("  FAIL %s: %s (line %d)\n", g_case, what, __LINE__); } } while (0)
enum { W = 64, H = 64, MAXN = W * H * 4 };   // MAXN: room for four layers of 16-byte blocks
static uint8_t *g_src, *g_alt;   // the copy's source, and the blocks the GPU writes into it, each in a pool of its own
static uint64_t g_tserial = 97000;
static void finish(void) { CHECK(mtl_wait(mtl_sub_commit(), 15000000000ull) && !mtl_last_commit_error(), "the submission completes"); }
static void noise(uint8_t *p, size_t n, uint32_t s) { for (size_t i = 0; i < n; i++) { s = s * 1664525u + 1013904223u; p[i] = (uint8_t)(s >> 24); } }
// The host texture's texels (or ASTC blocks) against the CPU's conversion of `blocks`, tightly packed images
static int equals(id<MTLTexture> mt, uint32_t format, int is3d, unsigned n_img, const uint8_t *blocks, size_t img) {
    uint32_t pf = 0; int bpp = 0, bw, bh, bpb = nvn_fmt_bpb(format, &bw, &bh), astc = is_astc4(mt.pixelFormat), same = 1;
    if (!astc && !nvn_bc_unpacked(format, &pf, &bpp)) return 0;
    size_t dp = astc ? (W / 4) * 16 : (size_t)W * (size_t)bpp, n = dp * (astc ? H / 4 : H); uint8_t *want = malloc(n);
    for (unsigned z = 0; z < n_img; z++) {
        const uint8_t *b = blocks + z * img; memset(want, 0, n);
        if (astc ? nvn_bc2astc(format, b, (size_t)(W / 4) * (size_t)bpb, W, H, want, dp) : nvn_bc_decode(format, b, (size_t)(W / 4) * (size_t)bpb, W, H, want, dp)) { same = 0; break; }
        id<MTLBuffer> rb = [g_dev newBufferWithLength:n options:MTLResourceStorageModeShared];
        id<MTLCommandBuffer> cb = q_cb(); id<MTLBlitCommandEncoder> e = [cb blitCommandEncoder];
        [e copyFromTexture:mt sourceSlice:is3d ? 0 : z sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, is3d ? z : 0) sourceSize:MTLSizeMake(W, H, 1) toBuffer:rb destinationOffset:0 destinationBytesPerRow:dp destinationBytesPerImage:n];
        [e endEncoding]; [cb commit]; [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted || memcmp(rb.contents, want, n)) same = 0;
    }
    free(want); return same;
}
typedef struct { tex_t t; pool_t pool; void *mem; size_t size; } fix_t;
static void fix_make(fix_t *f, int target, uint32_t format, unsigned depth, int flags, const void *fill) {
    size_t pg = (size_t)getpagesize(); memset(f, 0, sizeof *f);
    f->t = (tex_t){.magic = MAGIC('T', 'E', 'X', 0), .serial = g_tserial++};
    f->t.d = (nvn_texdesc){.target = target, .format = format, .width = W, .height = H, .depth = depth, .levels = 1, .samples = 1};
    nvn_tex_layout(&f->t.d, &f->t.L); f->size = MAX((size_t)65536, (f->t.L.size + pg - 1) & ~(pg - 1));
    if (posix_memalign(&f->mem, pg, f->size)) abort(); memset(f->mem, 0, f->size);
    if (fill) CHECK(!nvn_swizzle(&f->t.d, 0, 0, fill, (W / 4) * 16, f->mem), "the storage is swizzled");
    f->pool = (pool_t){.magic = MAGIC('P', 'O', 'O', 'L'), .mem = f->mem, .size = f->size, .flags = flags};
    f->t.pool = &f->pool; f->t.mem = f->mem; mtl_pool_add(f->mem, f->size);
    if (!(flags & NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS)) nvn_dirty_add_range(f->mem, f->size);
    mtl_tex_init(&f->t);
}
static void fix_free(fix_t *f) {
    mtl_tex_release(&f->t); mtl_drain(); mtl_alias_drop_pool(&f->pool);
    if (!(f->pool.flags & NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS)) nvn_dirty_remove_range(f->mem);
    mtl_pool_del(f->mem); mtl_drain(); free(f->mem);
}
enum { BY_CPU, BY_UPDATE, BY_COPY, BY_TEXTURE, BY_EARLIER };   // who writes the source's new blocks
static const char *const BY[] = {"written by the CPU", "an update in the same submission", "a copy in the same submission", "a texture → buffer copy in the same submission", "a copy of an earlier submission still running"};
static void copy_case(const char *name, int target, uint32_t format, unsigned depth, int by) {
    char label[160]; snprintf(label, sizeof label, "%s, source: %s", name, BY[by]); g_case = label;
    int bw, bh, bpb = nvn_fmt_bpb(format, &bw, &bh); size_t img = (size_t)(W / 4) * (H / 4) * (size_t)bpb, n = img * depth;
    fix_t f; fix_make(&f, target, format, depth, NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED, NULL);
    noise(g_src, n, 11u + format); noise(g_alt, n, 977u + format + (uint32_t)by);
    fix_t u; if (by == BY_TEXTURE) fix_make(&u, NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGBA8, 1, NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED, NULL);
    if (by == BY_CPU) memcpy(g_src, g_alt, n);
    id<MTLSharedEvent> ev = nil;
    if (by == BY_EARLIER) {   // held on the queue until 200 ms from now, so that it is still to run when the next submission is encoded
        ev = [g_dev newSharedEvent]; mtl_wait_gl_event((__bridge void *)ev, 1);
        mtl_sub_begin(); mtl_sub_copy((uint64_t)g_alt, (uint64_t)g_src, n); mtl_sub_commit();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * (int64_t)NSEC_PER_MSEC), dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ ev.signaledValue = 1; });
    }
    p_copy_b2t cp = {.src = (uint64_t)g_src, .tex = &f.t, .r = {.width = W, .height = H, .depth = (int)depth}};
    mtl_sub_begin();
    if (by == BY_UPDATE) mtl_sub_update(g_alt, (uint64_t)g_src, n);
    if (by == BY_COPY) mtl_sub_copy((uint64_t)g_alt, (uint64_t)g_src, n);
    if (by == BY_TEXTURE) {   // a game's own block compressor: a texture of block data, copied into the buffer
        int rows = (int)(n / (W * 4)); p_copy_b2t in = {.src = (uint64_t)g_alt, .tex = &u.t, .r = {.width = W, .height = rows, .depth = 1}}, out = in; out.src = (uint64_t)g_src;
        copy_b2t(&in, COPY_STRIDES_OFF); copy_t2b(&out, COPY_STRIDES_OFF);
    }
    uint64_t waits = atomic_load(&g_read_v);
    copy_b2t(&cp, COPY_STRIDES_OFF);
    waits = atomic_load(&g_read_v) - waits;
    finish();
    if (by == BY_CPU) CHECK(!waits, "no wait for the GPU when it does not write the source");
    mtl_sub_begin(); id<MTLTexture> mt = tex_mtl(&f.t); finish();
    CHECK(mt && !mtl_fmt_block_bc(mt.pixelFormat), "the texture is not kept in BC");
    CHECK(!memcmp(g_src, g_alt, n), "the GPU wrote the source");
    CHECK(mt && equals(mt, format, target == NVN_TEXTURE_TARGET_3D, depth, g_alt, img), "the texture holds the new blocks");
    if (by == BY_TEXTURE) fix_free(&u);
    fix_free(&f);
}
// The source mapped into a sparse pool: the GPU writes it at one address, the copy reads it at the other
static void alias_case(int read_virtual, int by) {
    int earlier = by == BY_EARLIER;
    char label[160]; snprintf(label, sizeof label, "BC3 read at the source's %s address, written at the other by %s", read_virtual ? "sparse" : "physical", BY[by]); g_case = label;
    enum { SZ = 0x40000 }; void *pm, *vm; if (posix_memalign(&pm, 0x10000, SZ) || posix_memalign(&vm, 0x10000, SZ)) abort(); memset(pm, 0, SZ);
    static pool_t phys, virt; pool_builder_t pb = {.mem = pm, .size = SZ, .flags = NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED | NVN_MEMORY_POOL_FLAGS_PHYSICAL}, vb = {.mem = NULL, .size = SZ, .flags = NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS | NVN_MEMORY_POOL_FLAGS_GPU_CACHED | NVN_MEMORY_POOL_FLAGS_VIRTUAL};
    memset(&phys, 0, sizeof phys); memset(&virt, 0, sizeof virt);
    CHECK(h_nvnMemoryPoolInitialize((NVNmemoryPool *)&phys, (NVNmemoryPoolBuilder *)&pb) && h_nvnMemoryPoolInitialize((NVNmemoryPool *)&virt, (NVNmemoryPoolBuilder *)&vb), "the pools");
    map_req q = {.phys = (NVNmemoryPool *)&phys, .poff = 0x20000, .voff = 0x10000, .size = 0x10000};   // a piece at another offset: a pool mapped whole takes the physical pool's own address
    CHECK(h_nvnMemoryPoolMapVirtual((NVNmemoryPool *)&virt, 1, (const NVNmappingRequest *)&q), "the mapping");
    uint64_t pa = h_nvnMemoryPoolGetBufferAddress((const NVNmemoryPool *)&phys) + 0x20000, va = h_nvnMemoryPoolGetBufferAddress((const NVNmemoryPool *)&virt) + 0x10000, n = (W / 4) * (H / 4) * 16;
    CHECK(va != pa && nvn_sparse_read_alias(va, va + n) && nvn_sparse_read_alias(pa, pa + n), "the source has two addresses");
    noise(g_alt, n, 31u + (uint32_t)(read_virtual * 8 + by));
    fix_t f; fix_make(&f, NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGBA_DXT5, 1, NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED, NULL);
    fix_t u; if (by == BY_TEXTURE) fix_make(&u, NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGBA8, 1, NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED, NULL);
    p_copy_b2t cp = {.src = read_virtual ? va : pa, .tex = &f.t, .r = {.width = W, .height = H, .depth = 1}}; uint64_t dst = read_virtual ? pa : va;
    if (earlier) {
        id<MTLSharedEvent> ev = [g_dev newSharedEvent]; mtl_wait_gl_event((__bridge void *)ev, 1);
        mtl_sub_begin(); mtl_sub_copy((uint64_t)g_alt, dst, n); mtl_sub_commit();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * (int64_t)NSEC_PER_MSEC), dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ ev.signaledValue = 1; });
    }
    mtl_sub_begin(); if (by == BY_COPY) mtl_sub_copy((uint64_t)g_alt, dst, n); if (by == BY_UPDATE) mtl_sub_update(g_alt, dst, n);
    if (by == BY_TEXTURE) {
        p_copy_b2t in = {.src = (uint64_t)g_alt, .tex = &u.t, .r = {.width = W, .height = (int)(n / (W * 4)), .depth = 1}}, out = in; out.src = dst;
        copy_b2t(&in, COPY_STRIDES_OFF); copy_t2b(&out, COPY_STRIDES_OFF);
    }
    copy_b2t(&cp, COPY_STRIDES_OFF); finish();
    mtl_sub_begin(); id<MTLTexture> mt = tex_mtl(&f.t); finish();
    CHECK(!memcmp((void *)(uintptr_t)pa, g_alt, n), "the GPU wrote the source");
    CHECK(mt && equals(mt, NVN_FORMAT_RGBA_DXT5, 0, 1, g_alt, n), "the texture holds the new blocks");
    if (by == BY_TEXTURE) fix_free(&u);
    fix_free(&f); h_nvnMemoryPoolFinalize((NVNmemoryPool *)&virt); h_nvnMemoryPoolFinalize((NVNmemoryPool *)&phys); mtl_drain(); free(pm); free(vm);
}
// BC6H storage in a CPU_NO_ACCESS pool whose bytes, read as halves, include NaN and infinity
static void init_case(const char *name, uint32_t format) {
    g_case = name; uint8_t blocks[(W / 4) * (H / 4) * 16]; noise(blocks, sizeof blocks, 5u + format);
    int nan = 0; for (size_t i = 0; i + 2 <= sizeof blocks; i += 2) { uint16_t v; memcpy(&v, blocks + i, 2); nan |= (v & 0x7c00) == 0x7c00; }
    CHECK(nan, "the blocks' bytes look like NaN or infinity as halves");
    fix_t f; fix_make(&f, NVN_TEXTURE_TARGET_2D, format, 1, NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS | NVN_MEMORY_POOL_FLAGS_GPU_CACHED, blocks);
    mtl_sub_begin(); id<MTLTexture> mt = tex_mtl(&f.t); finish();
    CHECK(mt && mt.pixelFormat == MTLPixelFormatRGBA16Float, "kept as RGBA16F");
    CHECK(mt && equals(mt, format, 0, 1, blocks, sizeof blocks), "the texture starts as its storage's blocks");
    fix_free(&f);
}
int main(void) { @autoreleasepool {
    setenv("DM_TEST_NO_BC", "1", 1);
    mtl_init();
    CHECK(no_bc(), "no-BC mode is forced");
    size_t pg = (size_t)getpagesize(), len = (MAXN + pg - 1) & ~(pg - 1); void *a, *b; if (posix_memalign(&a, pg, len) || posix_memalign(&b, pg, len)) abort();
    g_src = a; g_alt = b; mtl_pool_add(g_src, len); mtl_pool_add(g_alt, len);
    static const struct { const char *name; int target; uint32_t format; unsigned depth; } C[] = {
        {"BC1", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGBA_DXT1, 1}, {"BC3", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGBA_DXT5, 1}, {"BC3 array", NVN_TEXTURE_TARGET_2D_ARRAY, NVN_FORMAT_RGBA_DXT5, 3},
        {"BC4", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGTC1_UNORM, 1}, {"BC5", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_RGTC2_UNORM, 1}, {"BC6H", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_BPTC_UFLOAT, 1},
        {"BC7", NVN_TEXTURE_TARGET_2D, NVN_FORMAT_BPTC_UNORM, 1}, {"BC3 3D", NVN_TEXTURE_TARGET_3D, NVN_FORMAT_RGBA_DXT5, 4}};
    for (size_t i = 0; i < sizeof C / sizeof *C; i++) for (int by = BY_CPU; by <= BY_EARLIER; by++) copy_case(C[i].name, C[i].target, C[i].format, C[i].depth, by);
    for (int v = 0; v < 2; v++) for (int by = BY_UPDATE; by <= BY_EARLIER; by++) alias_case(v, by);
    init_case("BC6H unsigned, first use", NVN_FORMAT_BPTC_UFLOAT); init_case("BC6H signed, first use", NVN_FORMAT_BPTC_SFLOAT);
    printf("nobc_cpu_reads: %d checks, %d failed\n", checks, failed);
    return failed != 0;
} }
