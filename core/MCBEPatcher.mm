#import "MCBEPatcher.h"

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <zlib.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

NS_ASSUME_NONNULL_BEGIN

namespace {

constexpr uint32_t kNopWord = 0xD503201FU;
constexpr uint32_t kMovX1XzrWord = 0xAA1F03E1U;
constexpr uint32_t kItem200ms = 0x0BEBC200U;
constexpr uint32_t kCamOrbitHash = 0x2FAA32EDU;
constexpr uint32_t kCamSeatHash = 0x8BF8C53CU;
constexpr uint32_t kCamDirectHash = 0x4925E01BU;
constexpr uint32_t kCamUpdateHash = 0x8027BF69U;
constexpr size_t kPageSize = 4096;

struct PatchError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

static uint16_t rd16(const uint8_t* p, size_t o) {
    return static_cast<uint16_t>(p[o] | (uint16_t(p[o + 1]) << 8));
}
static uint32_t rd32(const uint8_t* p, size_t o) {
    return uint32_t(p[o]) | (uint32_t(p[o + 1]) << 8) |
           (uint32_t(p[o + 2]) << 16) | (uint32_t(p[o + 3]) << 24);
}
static uint32_t rd32be(const uint8_t* p, size_t o) {
    return (uint32_t(p[o]) << 24) | (uint32_t(p[o + 1]) << 16) |
           (uint32_t(p[o + 2]) << 8) | uint32_t(p[o + 3]);
}
static uint64_t rd64(const uint8_t* p, size_t o) {
    return uint64_t(rd32(p, o)) | (uint64_t(rd32(p, o + 4)) << 32);
}
static void wr16(uint8_t* p, size_t o, uint16_t v) {
    p[o] = uint8_t(v); p[o + 1] = uint8_t(v >> 8);
}
static void wr32(uint8_t* p, size_t o, uint32_t v) {
    for (int i = 0; i < 4; i++) p[o + i] = uint8_t(v >> (8 * i));
}
static void wr32be(uint8_t* p, size_t o, uint32_t v) {
    p[o] = uint8_t(v >> 24); p[o + 1] = uint8_t(v >> 16);
    p[o + 2] = uint8_t(v >> 8); p[o + 3] = uint8_t(v);
}
static void wr64(uint8_t* p, size_t o, uint64_t v) {
    wr32(p, o, uint32_t(v)); wr32(p, o + 4, uint32_t(v >> 32));
}

static std::string hexBytes(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string out;
    out.resize(n * 2);
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = d[p[i] >> 4];
        out[i * 2 + 1] = d[p[i] & 15];
    }
    return out;
}
static std::string hexBytes(const std::vector<uint8_t>& v) {
    return hexBytes(v.data(), v.size());
}
static std::string hex0x(uint64_t v) {
    char b[32];
    snprintf(b, sizeof(b), "0x%llx", (unsigned long long)v);
    return b;
}
static NSString* ns(const std::string& s) {
    NSString* r = [NSString stringWithUTF8String:s.c_str()];
    return r ?: @"";
}
static NSString* nsOptional(const std::string& s) {
    return s.empty() ? @"" : ns(s);
}
static std::string stdString(id obj) {
    if (!obj || obj == NSNull.null) return {};
    if ([obj isKindOfClass:[NSString class]]) {
        const char* p = [(NSString*)obj UTF8String];
        return p ? std::string(p) : std::string();
    }
    return {};
}
static std::string hexToStdString(id obj) {
    std::string s = stdString(obj);
    std::string clean;
    clean.reserve(s.size());
    for (char c : s) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F')) clean.push_back(c);
    }
    if (clean.size() % 2) throw PatchError("十六进制字符串长度不是偶数");
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
    };
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        out.push_back(uint8_t((val(clean[i]) << 4) | val(clean[i + 1])));
    }
    return std::string(out.begin(), out.end());
}

static std::string sha256Bytes(const uint8_t* p, size_t n) {
    unsigned char h[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, p, (CC_LONG)n);
    CC_SHA256_Final(h, &ctx);
    return hexBytes(h, CC_SHA256_DIGEST_LENGTH);
}

static uint64_t fileSizeOfFd(int fd) {
    struct stat st {};
    if (fstat(fd, &st) != 0) throw PatchError("读取文件信息失败");
    return uint64_t(st.st_size);
}
static uint64_t fileSizeOfPath(const std::string& path) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) throw PatchError("找不到输入文件");
    return uint64_t(st.st_size);
}
static void preadAll(int fd, void* dst, size_t n, uint64_t off) {
    uint8_t* p = static_cast<uint8_t*>(dst);
    while (n) {
        ssize_t r = pread(fd, p, n, (off_t)off);
        if (r < 0) { if (errno == EINTR) continue; throw PatchError("读取文件失败"); }
        if (r == 0) throw PatchError("文件长度小于记录范围");
        p += r; n -= size_t(r); off += uint64_t(r);
    }
}
static void pwriteAll(int fd, const void* src, size_t n, uint64_t off) {
    const uint8_t* p = static_cast<const uint8_t*>(src);
    while (n) {
        ssize_t r = pwrite(fd, p, n, (off_t)off);
        if (r < 0) { if (errno == EINTR) continue; throw PatchError("写入文件失败"); }
        p += r; n -= size_t(r); off += uint64_t(r);
    }
}
static void writeAllFd(int fd, const void* src, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(src);
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r < 0) { if (errno == EINTR) continue; throw PatchError("写入输出文件失败"); }
        p += r; n -= size_t(r);
    }
}
static std::vector<uint8_t> readFileRange(const std::string& path, uint64_t off, size_t n) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) throw PatchError("打开文件失败");
    std::vector<uint8_t> out(n);
    try { preadAll(fd, out.data(), n, off); close(fd); }
    catch (...) { close(fd); throw; }
    return out;
}
static void writeFileRange(const std::string& path, uint64_t off, const void* p, size_t n) {
    int fd = open(path.c_str(), O_RDWR);
    if (fd < 0) throw PatchError("打开临时主程序失败");
    try { pwriteAll(fd, p, n, off); close(fd); }
    catch (...) { close(fd); throw; }
}
static void copyRange(int inFd, uint64_t inOff, int outFd, uint64_t n) {
    std::array<uint8_t, 1 << 20> buf{};
    while (n) {
        size_t chunk = size_t(std::min<uint64_t>(n, buf.size()));
        preadAll(inFd, buf.data(), chunk, inOff);
        writeAllFd(outFd, buf.data(), chunk);
        inOff += chunk; n -= chunk;
    }
}
static void copyWholeFile(const std::string& src, const std::string& dst) {
    NSError* err = nil;
    [[NSFileManager defaultManager] removeItemAtPath:ns(dst) error:nil];
    if (![[NSFileManager defaultManager] copyItemAtPath:ns(src) toPath:ns(dst) error:&err])
        throw PatchError([err.localizedDescription UTF8String] ?: "复制文件失败");
}

struct TempDir {
    std::string path;
    TempDir() {
        NSString* p = [NSTemporaryDirectory() stringByAppendingPathComponent:
                       [NSString stringWithFormat:@"mcbetweak-%@", NSUUID.UUID.UUIDString]];
        NSError* err = nil;
        if (![[NSFileManager defaultManager] createDirectoryAtPath:p
                                      withIntermediateDirectories:YES attributes:nil error:&err])
            throw PatchError([err.localizedDescription UTF8String] ?: "创建临时目录失败");
        path = p.UTF8String;
    }
    ~TempDir() {
        [[NSFileManager defaultManager] removeItemAtPath:ns(path) error:nil];
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    std::string file(const std::string& name) const { return path + "/" + name; }
};

// ---------------------------------------------------------------------------
// ARM64 decoder (only the instruction classes used by the two semantic scans)
// ---------------------------------------------------------------------------

struct Insn {
    uint64_t addr = 0;
    uint32_t word = 0;
    bool isNop = false;
    bool isRet = false;
    bool isB = false;
    bool isBl = false;
    bool isBlr = false;
    bool isBCond = false;
    bool isCbzTbz = false;
    bool isBr = false;
    bool isCall = false;
    bool isBranchForVirtual = false; // b, bl, ret, br, b.*
    bool isStore = false;
    bool isLoad = false;
    bool isLdr = false;       // mnemonics starting with ldr (not ldur/ldp)
    bool isStoreOrNop = false;
    bool isEpilogueLoad = false;
    bool isAddSp = false;
    bool isAddReg = false;
    bool isMovReg = false;
    bool isMovZ = false;
    bool isMovK = false;
    bool isMovN = false;
    bool isUmaddlOrMadd = false;
    bool hasImm7f7fffff = false;
    bool isBlrTarget = false;
    int rd = -1, rn = -1, rm = -1, rt = -1, rt2 = -1;
    int sf = 0, hw = 0, imm16 = 0;
    uint64_t movImmValue = 0;
    int memDisp = 0;
    uint64_t blTarget = 0;
    uint32_t writes = 0; // GPR bit mask 0..30
};

static inline void markWrite(Insn& out, int r) {
    if (r >= 0 && r < 31) out.writes |= (1u << r);
}
static inline int regFromBits(uint32_t w, int shift) { return int((w >> shift) & 31); }

static bool looksLikeControlFlowWord(uint32_t w) {
    if ((w & 0xFC000000U) == 0x14000000U || (w & 0xFC000000U) == 0x94000000U) return true;
    if ((w & 0xFF000000U) == 0x54000000U) return true;
    uint32_t r = w & 0xFFFFFC1FU;
    if (r == 0xD65F0000U || r == 0xD61F0000U || r == 0xD63F0000U) return true;
    if ((w & 0x7E000000U) == 0x34000000U) return true;
    if ((w & 0x7E000000U) == 0x36000000U) return true;
    return false;
}

static Insn decodeInsn(uint64_t addr, uint32_t w) {
    Insn o; o.addr = addr; o.word = w;
    if (w == kNopWord) {
        o.isNop = true; o.isStoreOrNop = true; return o;
    }

    // RET / BR / BLR
    uint32_t br = w & 0xFFFFFC1FU;
    if (br == 0xD65F0000U) { o.isRet = true; o.isBranchForVirtual = true; return o; }
    if (br == 0xD61F0000U) { o.isBr = true; o.isBranchForVirtual = true; return o; }
    if (br == 0xD63F0000U) {
        o.isBlr = true; o.isCall = true; o.isBranchForVirtual = true; o.isBlrTarget = true;
        return o;
    }

    // B / BL
    if ((w & 0xFC000000U) == 0x14000000U || (w & 0x94000000U) == 0x94000000U) {
        bool bl = (w & 0x80000000U) != 0;
        int32_t imm26 = int32_t(w & 0x03FFFFFFU);
        if (imm26 & 0x02000000) imm26 |= int32_t(0xFC000000U);
        o.blTarget = uint64_t(int64_t(addr) + int64_t(imm26) * 4);
        if (bl) { o.isBl = true; o.isCall = true; o.isBranchForVirtual = true; }
        else { o.isB = true; o.isBranchForVirtual = true; }
        return o;
    }
    // B.cond
    if ((w & 0xFF000000U) == 0x54000000U) {
        o.isBCond = true; o.isBranchForVirtual = true; return o;
    }
    // CBZ/CBNZ and TBZ/TBNZ
    if ((w & 0x7E000000U) == 0x34000000U ||
        (w & 0x7E000000U) == 0x36000000U) {
        o.isCbzTbz = true; return o;
    }

    // Load/store pair
    if ((w & 0x3A000000U) == 0x28000000U) {
        bool load = ((w >> 22) & 1U) != 0;
        bool vec = ((w >> 26) & 1U) != 0;
        o.isLoad = load; o.isStore = !load;
        o.rn = regFromBits(w, 5);
        o.rt = int(w & 31U);
        o.rt2 = regFromBits(w, 10);
        if (load) {
            if (!vec) { markWrite(o, o.rt); markWrite(o, o.rt2); }
            if (o.rn == 31) o.isEpilogueLoad = true;
        } else {
            o.isStoreOrNop = true;
        }
        return o;
    }

    // Single load/store register family: unsigned immediate (0x39) and
    // unscaled/pre/post/register-offset (0x38).
    uint32_t lsfam = w & 0x3B000000U;
    if (lsfam == 0x39000000U || lsfam == 0x38000000U) {
        uint32_t opc = (w >> 22) & 3U;
        bool load = opc != 0;
        bool vec = ((w >> 26) & 1U) != 0;
        o.isLoad = load; o.isStore = !load;
        o.rn = regFromBits(w, 5);
        o.rt = int(w & 31U);
        if (load) {
            if (!vec) markWrite(o, o.rt);
            if (o.rn == 31) o.isEpilogueLoad = true;
            uint32_t mode = (w >> 10) & 3U;
            if (lsfam == 0x39000000U) {
                o.isLdr = true;
                uint32_t size = (w >> 30) & 3U;
                uint32_t scale = 1U << size;
                uint32_t imm12 = (w >> 10) & 0xFFFU;
                if (!vec) o.memDisp = int(imm12 * scale);
            } else if (mode != 2U) {
                // ldur has mode 0; ldr pre/post index has mode 1/3.
                if (mode != 0U) o.isLdr = true;
                int32_t imm9 = int32_t((w >> 12) & 0x1FFU);
                if (imm9 & 0x100) imm9 |= ~0x1FF;
                if (!vec) o.memDisp = imm9;
                if (mode == 0U && !vec) o.isLdr = false;
            }
        } else {
            o.isStoreOrNop = true;
        }
        return o;
    }

    // MOVZ / MOVK / MOVN
    uint32_t top = w & 0xFF800000U;
    if (top == 0x52800000U || top == 0x72800000U ||
        top == 0xD2800000U || top == 0xF2800000U) {
        o.sf = (top == 0xD2800000U || top == 0xF2800000U) ? 1 : 0;
        o.hw = int((w >> 21) & 3U);
        o.imm16 = int((w >> 5) & 0xFFFFU);
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        if (top == 0x52800000U || top == 0xD2800000U) {
            o.isMovZ = true;
            uint64_t v = uint64_t(uint32_t(o.imm16) << (16 * o.hw));
            if (o.sf == 0) v &= 0xFFFFFFFFULL;
            o.movImmValue = v;
        } else {
            o.isMovK = true;
        }
        return o;
    }
    if (top == 0x12800000U || top == 0x92800000U) {
        o.isMovN = true;
        o.sf = (top == 0x92800000U) ? 1 : 0;
        o.hw = int((w >> 21) & 3U);
        o.imm16 = int((w >> 5) & 0xFFFFU);
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        uint64_t mask = o.sf ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
        uint64_t v = (~(uint64_t(o.imm16) << (16 * o.hw))) & mask;
        o.movImmValue = v;
        if (v == 0x7F7FFFFFULL) o.hasImm7f7fffff = true;
        return o;
    }

    // MOV (register) alias: ORR Rd, ZR, Rm
    if ((w & 0xFFE0FFE0U) == 0xAA0003E0U || (w & 0xFFE0FFE0U) == 0x2A0003E0U) {
        o.isMovReg = true;
        o.rd = int(w & 31U);
        o.rm = regFromBits(w, 16);
        o.sf = (w & 0x80000000U) ? 1 : 0;
        markWrite(o, o.rd);
        return o;
    }

    // ADD/SUB (shifted register)
    uint32_t ar = w & 0x7F200000U;
    if (ar == 0x0B000000U || ar == 0x4B000000U) {
        o.rd = int(w & 31U);
        o.rn = regFromBits(w, 5);
        o.rm = regFromBits(w, 16);
        o.sf = (w & 0x80000000U) ? 1 : 0;
        markWrite(o, o.rd);
        if (ar == 0x0B000000U && ((w >> 29) & 1U) == 0) {
            o.isAddReg = true;
        }
        return o;
    }

    // ADD/SUB (immediate)
    uint32_t ai = w & 0x7F800000U;
    if (ai == 0x11000000U || ai == 0x51000000U) {
        o.rd = int(w & 31U);
        o.rn = regFromBits(w, 5);
        markWrite(o, o.rd);
        if (ai == 0x11000000U && o.rd == 31 && o.rn == 31) o.isAddSp = true;
        return o;
    }

    // Bitfield: SBFM/BFM/UBFM (includes LSR/UBFX forms)
    uint32_t bf = w & 0x7F800000U;
    if (bf == 0x13000000U || bf == 0x33000000U || bf == 0x53000000U) {
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        return o;
    }

    // Logical (shifted register): AND / ORR / EOR
    uint32_t lg = w & 0x7F200000U;
    if (lg == 0x0A000000U || lg == 0x2A000000U || lg == 0x4A000000U) {
        o.rd = int(w & 31U);
        o.rn = regFromBits(w, 5);
        o.rm = regFromBits(w, 16);
        markWrite(o, o.rd);
        return o;
    }

    // CSEL / CSINC / CSINV / CSNEG / CSET
    if ((w & 0x7FE00000U) == 0x1A800000U) {
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        return o;
    }

    // ADRP / ADR
    if ((w & 0x9F000000U) == 0x90000000U || (w & 0x9F000000U) == 0x10000000U) {
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        return o;
    }

    // UMADDL / MADD (3-source)
    if ((w & 0xFFE08000U) == 0x9BA00000U ||
        (w & 0xFFE08000U) == 0x9B000000U) {
        o.isUmaddlOrMadd = true;
        o.rd = int(w & 31U);
        markWrite(o, o.rd);
        return o;
    }

    return o;
}

static bool allStoreOrNop(const std::vector<Insn>& v, int a, int b) {
    for (int i = a; i < b; i++) if (!v[i].isStoreOrNop) return false;
    return true;
}

// ---------------------------------------------------------------------------
// Mach-O parsing
// ---------------------------------------------------------------------------

struct AppInfo {
    std::string version, build, bundleId, executable, plistName;
};

struct SectionInfo {
    std::string seg, name;
    uint64_t addr = 0, size = 0;
    uint32_t offset = 0, flags = 0;
};
struct SegmentInfo {
    std::string name;
    uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
};
struct SliceInfo {
    const uint8_t* raw = nullptr;
    size_t rawSize = 0;
    size_t base = 0, size = 0;
    uint32_t cputype = 0, cpusubtype = 0, filetype = 0;
    std::string arch, uuid, sha256;
    std::vector<SegmentInfo> segments;
    std::vector<SectionInfo> sections;
    uint64_t imageBase = 0;
    uint64_t textVa = 0, textSize = 0, textOff = 0;
    std::vector<uint64_t> functionStarts;
    int cryptid = 0, cryptoff = 0, cryptsize = 0;
    bool hasCodeSignature = false;
    std::string minos, sdk;
    int platform = 0;

    std::optional<uint64_t> vmToFileOff(uint64_t va) const {
        for (const auto& s : segments) {
            if (s.filesize && va >= s.vmaddr && va < s.vmaddr + s.filesize) {
                uint64_t rel = s.fileoff + (va - s.vmaddr);
                if (rel < size) return rel;
            }
        }
        return std::nullopt;
    }
    const SegmentInfo* segment(const std::string& name) const {
        for (const auto& s : segments) if (s.name == name) return &s;
        return nullptr;
    }
    const SectionInfo* section(const std::string& name, const std::string& seg) const {
        for (const auto& s : sections) if (s.name == name && s.seg == seg) return &s;
        return nullptr;
    }
    std::optional<std::string> pageHash(int page) const {
        uint64_t start = uint64_t(page) * kPageSize;
        if (start >= size) return std::nullopt;
        size_t n = size_t(std::min<uint64_t>(kPageSize, size - start));
        return sha256Bytes(raw + base + start, n);
    }
};

static std::string versionString(uint32_t v) {
    char b[64];
    snprintf(b, sizeof(b), "%u.%u.%u", (v >> 16) & 0xFFFF, (v >> 8) & 0xFF, v & 0xFF);
    return b;
}

static SliceInfo parseSlice(const uint8_t* raw, size_t rawSize, size_t base, size_t size) {
    if (base + 32 > rawSize || base + size > rawSize) throw PatchError("Mach-O slice 越界");
    SliceInfo s; s.raw = raw; s.rawSize = rawSize; s.base = base; s.size = size;
    const uint8_t* p = raw + base;
    uint32_t magic = rd32(p, 0);
    if (magic != 0xFEEDFACFU) throw PatchError("不支持的 Mach-O magic");
    s.cputype = rd32(p, 4); s.cpusubtype = rd32(p, 8); s.filetype = rd32(p, 12);
    if (s.cputype == 0x0100000CU)
        s.arch = ((s.cpusubtype & 0x00FFFFFFU) == 2) ? "arm64e" : "arm64";
    else if (s.cputype == 0x01000007U) s.arch = "x86_64";
    else {
        char b[32]; snprintf(b, sizeof(b), "cpu_0x%x", s.cputype); s.arch = b;
    }
    s.sha256 = sha256Bytes(raw + base, size);
    uint32_t ncmds = rd32(p, 16), sizeofcmds = rd32(p, 20);
    size_t off = 32;
    if (32 + sizeofcmds > size) throw PatchError("Mach-O load commands 越界");
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > 32 + sizeofcmds) throw PatchError("Mach-O load command 越界");
        uint32_t cmd = rd32(p, off), cmdsize = rd32(p, off + 4);
        if (cmdsize < 8 || off + cmdsize > 32 + sizeofcmds) throw PatchError("Mach-O load command 尺寸错误");
        const uint8_t* d = p + off;
        if (cmd == 0x19 && cmdsize >= 72) { // LC_SEGMENT_64
            SegmentInfo si;
            char nb[17]; memcpy(nb, d + 8, 16); nb[16] = 0;
            si.name = nb;
            si.vmaddr = rd64(d, 24); si.vmsize = rd64(d, 32);
            si.fileoff = rd64(d, 40); si.filesize = rd64(d, 48);
            uint32_t nsects = rd32(d, 64);
            s.segments.push_back(si);
            size_t pos = 72;
            for (uint32_t k = 0; k < nsects; k++) {
                if (pos + 80 > cmdsize) throw PatchError("Mach-O section 表越界");
                SectionInfo sec;
                char sn[17], sg[17]; memcpy(sn, d + pos, 16); sn[16] = 0;
                memcpy(sg, d + pos + 16, 16); sg[16] = 0;
                sec.name = sn; sec.seg = sg;
                sec.addr = rd64(d, pos + 32); sec.size = rd64(d, pos + 40);
                sec.offset = rd32(d, pos + 48); sec.flags = rd32(d, pos + 56);
                s.sections.push_back(sec);
                pos += 80;
            }
        } else if (cmd == 0x1B && cmdsize >= 24) {
            const uint8_t* u = d + 8;
            char b[64]; snprintf(b, sizeof(b),
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                u[0],u[1],u[2],u[3],u[4],u[5],u[6],u[7],u[8],u[9],u[10],u[11],u[12],u[13],u[14],u[15]);
            s.uuid = b;
        } else if (cmd == 0x32 && cmdsize >= 24) {
            s.platform = int(rd32(d, 8));
            s.minos = versionString(rd32(d, 12));
            s.sdk = versionString(rd32(d, 16));
        } else if (cmd == 0x2C && cmdsize >= 24) {
            s.cryptoff = int(rd32(d, 8)); s.cryptsize = int(rd32(d, 12)); s.cryptid = int(rd32(d, 16));
        } else if (cmd == 0x1D && cmdsize >= 16) {
            s.hasCodeSignature = true;
        }
        off += cmdsize;
    }
    const SectionInfo* text = s.section("__text", "__TEXT");
    if (!text) throw PatchError("找不到 __TEXT,__text");
    s.textVa = text->addr; s.textSize = text->size; s.textOff = text->offset;
    const SegmentInfo* textSeg = s.segment("__TEXT");
    s.imageBase = textSeg ? textSeg->vmaddr : (s.segments.empty() ? 0 : s.segments[0].vmaddr);
    // LC_FUNCTION_STARTS
    off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        const uint8_t* d = p + off;
        uint32_t cmd = rd32(d, 0), cmdsize = rd32(d, 4);
        if (cmd == 0x26 && cmdsize >= 16) {
            uint32_t dataoff = rd32(d, 8), datasize = rd32(d, 12);
            if (uint64_t(base) + dataoff + datasize > rawSize) throw PatchError("LC_FUNCTION_STARTS 越界");
            const uint8_t* blob = raw + base + dataoff;
            size_t pos = 0; uint64_t addr = s.imageBase;
            while (pos < datasize) {
                uint64_t delta = 0; int sh = 0;
                while (pos < datasize) {
                    uint8_t b = blob[pos++];
                    delta |= uint64_t(b & 0x7F) << sh;
                    if (!(b & 0x80)) break;
                    sh += 7;
                }
                if (delta == 0) break;
                addr += delta;
                if (addr >= s.textVa && addr < s.textVa + s.textSize) s.functionStarts.push_back(addr);
            }
            std::sort(s.functionStarts.begin(), s.functionStarts.end());
            s.functionStarts.erase(std::unique(s.functionStarts.begin(), s.functionStarts.end()), s.functionStarts.end());
            break;
        }
        off += cmdsize;
    }
    return s;
}

static std::optional<SliceInfo> selectArm64Slice(const NSData* data) {
    const uint8_t* raw = static_cast<const uint8_t*>(data.bytes);
    size_t len = data.length;
    if (len < 28) throw PatchError("文件过短");
    uint32_t m = rd32be(raw, 0);
    if (m == 0xCAFEBABEU || m == 0xCAFEBABFU) {
        uint32_t nfat = rd32be(raw, 4);
        size_t off = 8;
        std::vector<SliceInfo> slices;
        for (uint32_t i = 0; i < nfat; i++) {
            uint64_t so = 0, sz = 0;
            if (m == 0xCAFEBABEU) {
                if (off + 20 > len) throw PatchError("fat header 越界");
                so = rd32be(raw, off + 8); sz = rd32be(raw, off + 12); off += 20;
            } else {
                if (off + 32 > len) throw PatchError("fat64 header 越界");
                so = uint64_t(rd32be(raw, off + 8)) | (uint64_t(rd32be(raw, off + 12)) << 32);
                sz = uint64_t(rd32be(raw, off + 16)) | (uint64_t(rd32be(raw, off + 20)) << 32);
                off += 32;
            }
            slices.push_back(parseSlice(raw, len, size_t(so), size_t(sz)));
        }
        for (const auto& s : slices) if (s.arch == "arm64") return s;
        for (const auto& s : slices) if (s.arch == "arm64e") return s;
        if (!slices.empty()) return slices[0];
        throw PatchError("没有 Mach-O slice");
    }
    if (rd32(raw, 0) == 0xFEEDFACFU) return parseSlice(raw, len, 0, len);
    throw PatchError("不是 64 位 Mach-O 或 fat Mach-O");
}

// ---------------------------------------------------------------------------
// Code image + semantic scanners
// ---------------------------------------------------------------------------

struct CodeImage {
    const uint8_t* text = nullptr;
    size_t textSize = 0;
    uint64_t textVa = 0;
    uint64_t textFileOff = 0;
    const std::vector<uint64_t>* starts = nullptr;

    uint64_t textEndVa() const { return textVa + (textSize & ~size_t(3)); }
    std::optional<std::pair<uint64_t, uint64_t>> functionFor(uint64_t va) const {
        if (va < textVa || va >= textEndVa() || !starts || starts->empty()) return std::nullopt;
        auto it = std::upper_bound(starts->begin(), starts->end(), va);
        if (it == starts->begin()) return std::nullopt;
        --it;
        uint64_t fs = *it;
        auto nx = it + 1;
        uint64_t fe = (nx == starts->end()) ? textEndVa() : *nx;
        return std::make_pair(fs, fe);
    }
    std::optional<std::pair<uint64_t, uint64_t>> functionBounds(uint64_t fs) const {
        if (!starts) return std::nullopt;
        auto it = std::lower_bound(starts->begin(), starts->end(), fs);
        if (it == starts->end() || *it != fs) return std::nullopt;
        auto nx = it + 1;
        uint64_t fe = (nx == starts->end()) ? textEndVa() : *nx;
        return std::make_pair(fs, fe);
    }
    const uint8_t* bytesAtVa(uint64_t va, size_t n) const {
        if (va < textVa) return nullptr;
        uint64_t off = va - textVa;
        if (off + n > textSize) return nullptr;
        return text + off;
    }
    uint64_t vaToFileOff(uint64_t va) const { return textFileOff + (va - textVa); }
    std::vector<Insn> disasmFunction(uint64_t fs) const {
        std::vector<Insn> out;
        auto b = functionBounds(fs);
        if (!b) return out;
        uint64_t start = b->first, end = b->second;
        uint64_t off = start - textVa;
        if (off >= textSize) return out;
        size_t len = size_t(std::min<uint64_t>(end - start, textSize - off)) & ~size_t(3);
        const uint8_t* p = text + off;
        size_t n = len / 4;
        out.reserve(n);
        for (size_t i = 0; i < n; i++) {
            out.push_back(decodeInsn(start + uint64_t(i) * 4, rd32(p, i * 4)));
        }
        return out;
    }
};

struct ConstantTarget {
    uint32_t value;
    const char* label;
};
static const ConstantTarget kTargets[] = {
    {kItem200ms, "item_delay_200ms"},
    {kCamOrbitHash, "CameraOrbitComponent"},
    {kCamSeatHash, "SeatThirdPersonCameraRadiusOverrideComponent"},
    {kCamDirectHash, "CameraDirectLookComponent"},
    {kCamUpdateHash, "UpdatePlayerFromCameraComponent"},
};

struct ConstEvent {
    uint32_t value = 0;
    std::string label;
    uint64_t startVa = 0, va = 0, fileOffset = 0;
    size_t wordIndex = 0, endWordIndex = 0;
    int reg = 0, sf = 0;
};

static std::vector<ConstEvent> scanConstantEvents(const CodeImage& code) {
    std::vector<ConstEvent> events;
    size_t n = code.textSize / 4;
    const uint8_t* p = code.text;
    for (size_t i = 0; i < n; i++) {
        uint32_t w = rd32(p, i * 4);
        uint32_t top = w & 0xFF800000U;
        int sf;
        if (top == 0x52800000U) sf = 0;
        else if (top == 0xD2800000U) sf = 1;
        else continue;
        int hw = int((w >> 21) & 3U);
        int imm = int((w >> 5) & 0xFFFFU);
        int rd = int(w & 31U);
        uint32_t movkBase = sf ? 0xF2800000U : 0x72800000U;
        for (const auto& t : kTargets) {
            uint16_t low = uint16_t(t.value & 0xFFFFU);
            uint16_t high = uint16_t(t.value >> 16);
            int needHw = -1, needImm = -1;
            if (hw == 0 && imm == low) { needHw = 1; needImm = high; }
            else if (hw == 1 && imm == high) { needHw = 0; needImm = low; }
            else continue;
            for (size_t j = i + 1; j < std::min(n, i + 7); j++) {
                uint32_t w2 = rd32(p, j * 4);
                if (looksLikeControlFlowWord(w2)) break;
                if ((w2 & 0xFF800000U) != movkBase) continue;
                if (int((w2 >> 21) & 3U) != needHw) continue;
                if (int((w2 >> 5) & 0xFFFFU) != needImm) continue;
                if (int(w2 & 31U) != rd) continue;
                ConstEvent e;
                e.value = t.value; e.label = t.label;
                e.startVa = code.textVa + uint64_t(i) * 4;
                e.va = code.textVa + uint64_t(j) * 4;
                e.fileOffset = code.vaToFileOff(e.va);
                e.wordIndex = i; e.endWordIndex = j; e.reg = rd; e.sf = sf;
                events.push_back(e);
                break;
            }
        }
    }
    return events;
}

struct Change {
    std::string tweak, kind, source;
    uint64_t va = 0, sliceOffset = 0, fileOffset = 0;
    std::vector<uint8_t> before, after;
};
struct Site {
    std::string state, instruction, currentHex, targetHex, group, functionText;
    uint64_t va = 0, fileOffset = 0, sliceOffset = 0;
    uint32_t word = 0;
    bool reference = false;
    int constAfterCall = 0;
    std::string vtableOffset, callTarget;
};
struct TweakResult {
    std::string source, state;
    bool usable = false;
    std::optional<uint64_t> function;
    std::vector<uint64_t> functionCandidates;
    std::vector<Site> sites;
    std::vector<Site> candidates;
    std::vector<Site> referenceCandidates;
    std::vector<Change> changes;
    std::vector<std::string> notes;
    int groupA = -1, groupB = -1;
    TweakResult* scanSub = nullptr; // optional pointer attached by Analysis
};

static std::optional<int> checkVirtualCall(const std::vector<Insn>& insns, int siteIdx) {
    bool sawLdr = false; int vtable = -1;
    int limit = std::min<int>(int(insns.size()), siteIdx + 9);
    for (int k = siteIdx + 1; k < limit; k++) {
        const Insn& in = insns[k];
        if (k > siteIdx + 1 && (in.writes & (1u << 1))) return std::nullopt;
        if (in.isBlr) {
            if (!sawLdr || vtable < 0) return std::nullopt;
            return vtable;
        }
        if (in.isB || in.isBl || in.isRet || in.isBr || in.isBCond) return std::nullopt;
        if (in.isLdr) {
            sawLdr = true;
            if (in.memDisp) vtable = in.memDisp;
        }
    }
    return std::nullopt;
}

static std::vector<Site> analyzeItemFunction(const CodeImage& code, uint64_t fs) {
    std::vector<Insn> insns = code.disasmFunction(fs);
    struct CE { bool has = false; uint64_t val = 0; int idx = -10000; };
    std::array<CE, 32> constMeta{};
    std::vector<Site> cands;
    std::set<uint64_t> seen;
    int lastCallIdx = -10000;
    std::optional<uint64_t> lastCallTarget;
    bool x0FromCall = false;

    auto addCandidate = [&](const Insn& ins, int idx, const std::string& state, int constReg, int constIdx) {
        if (seen.count(ins.addr)) return;
        auto vt = checkVirtualCall(insns, idx);
        if (!vt.has_value()) return;
        seen.insert(ins.addr);
        bool constAfterCall = constIdx > lastCallIdx;
        Site s;
        s.va = ins.addr; s.fileOffset = code.vaToFileOff(ins.addr);
        s.sliceOffset = ins.addr - code.textVa;
        s.state = state;
        s.instruction = "0x" + hex0x(ins.word).substr(2);
        s.reference = constAfterCall && (*vt != 0);
        s.constAfterCall = constAfterCall ? 1 : 0;
        s.vtableOffset = hex0x(uint64_t(*vt));
        if (lastCallTarget) s.callTarget = hex0x(*lastCallTarget);
        s.functionText = hex0x(fs);
        s.word = ins.word;
        cands.push_back(s);
    };

    for (int idx = 0; idx < int(insns.size()); idx++) {
        const Insn& ins = insns[idx];
        if (ins.isAddReg && ins.rd == 1 && ins.rn == 0 && ins.rm >= 0 && ins.rm < 32) {
            if (constMeta[ins.rm].has && constMeta[ins.rm].val == kItem200ms &&
                x0FromCall && idx - lastCallIdx <= 12) {
                addCandidate(ins, idx, "unpatched", ins.rm, constMeta[ins.rm].idx);
            }
        } else if (ins.isMovReg && ins.rd == 1 && ins.rm == 31) {
            if (x0FromCall && idx - lastCallIdx <= 12) {
                int bestIdx = -10000, bestReg = -1;
                for (int r = 0; r < 31; r++) {
                    if (constMeta[r].has && constMeta[r].val == kItem200ms &&
                        idx - constMeta[r].idx <= 8 && constMeta[r].idx > bestIdx) {
                        bestIdx = constMeta[r].idx; bestReg = r;
                    }
                }
                if (bestReg >= 0) addCandidate(ins, idx, "applied", bestReg, bestIdx);
            }
        }

        if (ins.isCall) {
            lastCallTarget = ins.isBl ? std::optional<uint64_t>(ins.blTarget) : std::nullopt;
            lastCallIdx = idx;
            x0FromCall = true;
            for (int r = 0; r <= 18; r++) constMeta[r] = CE{};
            continue;
        }

        if (ins.isMovZ) {
            int reg = ins.rd;
            if (reg >= 0 && reg < 32) {
                int shift = 16 * ins.hw;
                uint64_t mask = ins.sf ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
                uint64_t v = (uint64_t(ins.imm16) << shift) & mask;
                constMeta[reg] = {true, v, idx};
            }
            continue;
        }
        if (ins.isMovK) {
            int reg = ins.rd;
            if (reg >= 0 && reg < 32 && constMeta[reg].has) {
                int shift = 16 * ins.hw;
                uint64_t mask = ins.sf ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
                uint64_t clear = ~(uint64_t(0xFFFF) << shift) & mask;
                uint64_t v = (constMeta[reg].val & clear) | ((uint64_t(ins.imm16) << shift) & mask);
                constMeta[reg].val = v;
                constMeta[reg].idx = idx;
            }
            continue;
        }

        bool movCopy = ins.isMovReg && ins.rd >= 0 && ins.rd < 32 && ins.rm >= 0 && ins.rm < 32;
        int copyD = ins.rd, copyS = ins.rm;
        for (int r = 0; r < 31; r++) if (ins.writes & (1u << r)) constMeta[r] = CE{};
        if (movCopy && copyD != 31 && constMeta[copyS].has) {
            constMeta[copyD] = constMeta[copyS];
        }
        if (ins.writes & (1u << 0)) x0FromCall = false;
    }
    std::sort(cands.begin(), cands.end(), [](const Site& a, const Site& b) { return a.va < b.va; });
    return cands;
}

static std::string stateOfSites(const std::vector<Site>& sites, const std::vector<Site>& selected) {
    bool anyApplied = false, anyUnpatched = false;
    for (const auto& s : selected) {
        if (s.state == "applied") anyApplied = true;
        else if (s.state == "unpatched") anyUnpatched = true;
        else return "ambiguous";
    }
    if (anyApplied && anyUnpatched) return "partial";
    if (anyApplied) return "applied";
    if (anyUnpatched) return "ready";
    return "ambiguous";
}

static TweakResult detectDelayScan(const CodeImage& code, const std::vector<ConstEvent>& events,
                                   const std::string& policy) {
    TweakResult out; out.source = "scan";
    std::map<uint64_t, std::vector<ConstEvent>> byFunc;
    for (const auto& ev : events) {
        if (ev.value != kItem200ms) continue;
        auto b = code.functionFor(ev.va);
        if (b) byFunc[b->first].push_back(ev);
    }
    std::vector<uint64_t> funcsToScan;
    for (const auto& kv : byFunc) if (kv.second.size() >= 2) funcsToScan.push_back(kv.first);
    if (funcsToScan.empty()) for (const auto& kv : byFunc) funcsToScan.push_back(kv.first);

    struct AF { uint64_t fs; std::vector<Site> cands; };
    std::vector<AF> analyzed;
    for (uint64_t fs : funcsToScan) {
        auto c = analyzeItemFunction(code, fs);
        if (c.size() >= 2) analyzed.push_back({fs, c});
    }
    if (analyzed.size() != 1) {
        out.state = analyzed.size() > 1 ? "ambiguous" : "not_found";
        out.usable = false;
        for (const auto& a : analyzed) {
            out.functionCandidates.push_back(a.fs);
            for (const auto& c : a.cands) out.candidates.push_back(c);
        }
        out.notes.push_back(analyzed.empty() ? "未找到包含两个以上冷却候选的函数" : "ItemDelay 候选函数数量不为 1");
        return out;
    }
    uint64_t fs = analyzed[0].fs;
    auto cands = analyzed[0].cands;
    out.function = fs;
    out.candidates = cands;
    for (const auto& c : cands) if (c.reference) out.referenceCandidates.push_back(c);
    std::vector<Site> selected;
    if (policy == "reference") {
        selected = out.referenceCandidates;
        if (selected.size() != 3) {
            out.state = "ambiguous"; out.usable = false;
            out.notes.push_back("reference 策略命中 " + std::to_string(selected.size()) + " 个站点，预期 3 个");
            return out;
        }
    } else {
        selected = cands;
        if (selected.size() < 2) {
            out.state = "ambiguous"; out.usable = false;
            out.notes.push_back("all 策略候选不足");
            return out;
        }
    }
    std::set<uint64_t> unique;
    for (const auto& c : selected) unique.insert(c.va);
    if (unique.size() != selected.size()) {
        out.state = "ambiguous"; out.usable = false;
        out.notes.push_back("候选地址重复");
        return out;
    }
    out.sites = selected;
    out.state = stateOfSites(out.sites, selected);
    if (out.state == "ready" || out.state == "partial") {
        for (const auto& c : selected) {
            if (c.state != "unpatched") continue;
            const uint8_t* bp = code.bytesAtVa(c.va, 4);
            if (!bp) {
                out.state = "conflict"; out.usable = false;
                out.notes.push_back("候选指令读取越界");
                return out;
            }
            Change ch;
            ch.tweak = "delay"; ch.va = c.va; ch.sliceOffset = c.sliceOffset;
            ch.fileOffset = c.fileOffset; ch.kind = "item_delay_add_to_zero"; ch.source = "scan";
            ch.before.assign(bp, bp + 4);
            ch.after = {0xE1, 0x03, 0x1F, 0xAA};
            out.changes.push_back(ch);
        }
    }
    out.usable = (out.state == "applied" || out.state == "ready" || out.state == "partial");
    if (!out.usable) out.changes.clear();
    return out;
}

static std::optional<int> findEpilogueStart(const std::vector<Insn>& insns, int retIdx) {
    int j = retIdx - 1;
    while (j >= 0) {
        const Insn& in = insns[j];
        if (in.isEpilogueLoad || in.isAddSp) { j--; continue; }
        break;
    }
    int start = j + 1;
    if (start < retIdx) return start;
    return std::nullopt;
}

static TweakResult analyzeCamFunction(const CodeImage& code, uint64_t fs) {
    TweakResult out; out.source = "scan"; out.function = fs;
    auto insns = code.disasmFunction(fs);
    if (insns.empty()) {
        out.state = "not_found"; out.usable = false;
        out.notes.push_back("函数反汇编为空");
        return out;
    }
    struct Group { std::vector<Insn> slots; };
    std::vector<Group> ga, gb;
    int dbgImm = 0, dbgPrev = 0, dbgPre = 0;
    int dbgRet = 0, dbgEpi = 0, dbgBl2 = 0, dbgTail = 0;

    for (int anchor = 0; anchor < int(insns.size()); anchor++) {
        if (!insns[anchor].hasImm7f7fffff) continue;
        dbgImm++;
        int prev = -1;
        for (int k = anchor - 1; k >= std::max(-1, anchor - 11); k--) {
            if (insns[k].isUmaddlOrMadd) { prev = k; break; }
        }
        if (prev < 0) continue;
        dbgPrev++;
        int preLen = anchor - prev - 1;
        if (preLen < 2 || !allStoreOrNop(insns, prev + 1, anchor)) continue;
        dbgPre++;
        std::vector<Insn> slots;
        for (int k = prev + 1; k < anchor; k++) slots.push_back(insns[k]);
        int k = anchor + 1;
        while (k < int(insns.size()) && insns[k].isStoreOrNop) {
            slots.push_back(insns[k]); k++;
        }
        if (slots.size() < 3) continue;
        ga.push_back({slots});
    }

    for (int retIdx = 0; retIdx < int(insns.size()); retIdx++) {
        if (!insns[retIdx].isRet) continue;
        dbgRet++;
        auto epi = findEpilogueStart(insns, retIdx);
        if (!epi) continue;
        dbgEpi++;
        int ws = std::max(0, *epi - 15);
        std::vector<int> bls;
        for (int k = ws; k < *epi; k++) if (insns[k].isBl) bls.push_back(k);
        if (bls.size() < 2) continue;
        dbgBl2++;
        int lastBl = bls.back();
        std::vector<Insn> tail;
        for (int k = lastBl + 1; k < *epi; k++) tail.push_back(insns[k]);
        if (tail.empty() || !allStoreOrNop(insns, lastBl + 1, *epi)) continue;
        dbgTail++;
        gb.push_back({tail});
    }

    if (ga.size() != 1 || gb.size() != 1) {
        out.state = "ambiguous"; out.usable = false;
        out.notes.push_back("DBG imm=" + std::to_string(dbgImm) + " prev=" + std::to_string(dbgPrev) +
                            " pre=" + std::to_string(dbgPre) + " ret=" + std::to_string(dbgRet) +
                            " epi=" + std::to_string(dbgEpi) + " bl2=" + std::to_string(dbgBl2) +
                            " tail=" + std::to_string(dbgTail));
        if (ga.size() != 1) out.notes.push_back("组 A 候选数=" + std::to_string(ga.size()));
        if (gb.size() != 1) out.notes.push_back("组 B 候选数=" + std::to_string(gb.size()));
        return out;
    }
    struct Slot { std::string group; Insn ins; };
    std::vector<Slot> slots;
    for (const auto& x : ga[0].slots) slots.push_back({"A", x});
    for (const auto& x : gb[0].slots) slots.push_back({"B", x});
    std::sort(slots.begin(), slots.end(), [](const Slot& a, const Slot& b) { return a.ins.addr < b.ins.addr; });
    std::set<std::string> states;
    for (const auto& sl : slots) {
        const uint8_t* bp = code.bytesAtVa(sl.ins.addr, 4);
        if (!bp) { out.state = "conflict"; out.usable = false; out.notes.push_back("槽位读取越界"); return out; }
        bool isNop = sl.ins.isNop || rd32(bp, 0) == kNopWord;
        bool isStore = sl.ins.isStore;
        if (!isNop && !isStore) {
            out.state = "conflict"; out.usable = false; out.notes.push_back("槽位不是写内存指令或 NOP"); return out;
        }
        Site s;
        s.va = sl.ins.addr; s.fileOffset = code.vaToFileOff(sl.ins.addr);
        s.sliceOffset = sl.ins.addr - code.textVa;
        s.group = sl.group; s.state = isNop ? "applied" : "unpatched";
        s.currentHex = hexBytes(bp, 4); s.targetHex = "1f2003d5";
        s.instruction = hex0x(sl.ins.word); s.functionText = hex0x(fs);
        s.word = sl.ins.word;
        states.insert(s.state);
        out.sites.push_back(s);
    }
    if (states == std::set<std::string>{"applied"}) out.state = "applied";
    else if (states == std::set<std::string>{"unpatched"}) out.state = "ready";
    else out.state = "partial";
    if (out.state == "ready") {
        for (const auto& s : out.sites) {
            if (s.state != "unpatched") continue;
            const uint8_t* bp = code.bytesAtVa(s.va, 4);
            Change ch;
            ch.tweak = "cam"; ch.va = s.va; ch.sliceOffset = s.sliceOffset;
            ch.fileOffset = s.fileOffset; ch.kind = "cam_nop"; ch.source = "scan";
            ch.before.assign(bp, bp + 4);
            ch.after = {0x1F, 0x20, 0x03, 0xD5};
            out.changes.push_back(ch);
        }
    }
    out.usable = (out.state == "applied" || out.state == "ready");
    if (!out.usable) out.changes.clear();
    out.groupA = int(ga[0].slots.size());
    out.groupB = int(gb[0].slots.size());
    return out;
}

static TweakResult detectCamScan(const CodeImage& code, const std::vector<ConstEvent>& events) {
    TweakResult out; out.source = "scan";
    std::map<uint32_t, std::set<uint64_t>> hashFuncs;
    for (uint32_t val : {kCamOrbitHash, kCamSeatHash, kCamDirectHash}) {
        for (const auto& ev : events) {
            if (ev.value != val) continue;
            auto b = code.functionFor(ev.va);
            if (b) hashFuncs[val].insert(b->first);
        }
    }
    std::vector<uint64_t> common;
    if (!hashFuncs.empty()) {
        common.assign(hashFuncs.begin()->second.begin(), hashFuncs.begin()->second.end());
        for (const auto& kv : hashFuncs) {
            std::vector<uint64_t> next;
            for (uint64_t x : common) if (kv.second.count(x)) next.push_back(x);
            common.swap(next);
        }
    }
    if (common.empty()) {
        out.state = "not_found"; out.usable = false;
        out.notes.push_back("未找到同时包含三个相机组件哈希的函数");
        return out;
    }
    std::vector<TweakResult> results;
    for (uint64_t fs : common) results.push_back(analyzeCamFunction(code, fs));
    std::vector<TweakResult> valid;
    for (const auto& r : results) {
        if (r.state == "applied" || r.state == "ready" || r.state == "partial") valid.push_back(r);
    }
    if (valid.size() == 1) {
        out = valid[0];
        out.source = "scan";
        for (const auto& r : results) if (r.function) out.functionCandidates.push_back(*r.function);
        out.usable = (out.state == "applied" || out.state == "ready");
        return out;
    }
    out.state = "ambiguous"; out.usable = false;
    for (const auto& r : results) {
        if (r.function) out.functionCandidates.push_back(*r.function);
        out.notes.insert(out.notes.end(), r.notes.begin(), r.notes.end());
    }
    out.notes.push_back("相机函数候选不唯一");
    return out;
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

struct ProfilePage { std::string original, patched; };
struct ProfileSite { uint64_t va = 0, fileOffset = 0; bool hasOriginal = false; std::vector<uint8_t> original; };
struct ProfileTweak {
    int page = -1; uint64_t function = 0;
    std::vector<uint8_t> target;
    std::vector<ProfileSite> sites;
    std::string patchedPageHash;
};
struct Profile {
    std::string id, version, build, bundleId, arch, sha256, uuid;
    uint64_t size = 0;
    std::map<int, ProfilePage> pages;
    std::map<std::string, ProfileTweak> tweaks;
};

static std::string nsString(id obj) {
    if (!obj || obj == NSNull.null) return {};
    return [obj isKindOfClass:[NSString class]] ? stdString(obj) : std::string();
}
static uint64_t nsUint(id obj) {
    if (!obj || obj == NSNull.null) return 0;
    if ([obj isKindOfClass:[NSNumber class]]) return [(NSNumber*)obj unsignedLongLongValue];
    if ([obj isKindOfClass:[NSString class]]) return strtoull([(NSString*)obj UTF8String], nullptr, 0);
    return 0;
}
static NSArray<NSDictionary*>* loadProfiles(NSString* profilesPath) {
    NSString* path = profilesPath;
    if (!path) {
        path = [[NSBundle mainBundle] pathForResource:@"profiles" ofType:@"json"];
    }
    if (!path) return @[];
    NSData* data = [NSData dataWithContentsOfFile:path];
    if (!data) return @[];
    NSError* err = nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
    if (![obj isKindOfClass:[NSDictionary class]]) return @[];
    NSArray* arr = ((NSDictionary*)obj)[@"profiles"];
    return [arr isKindOfClass:[NSArray class]] ? arr : @[];
}

static std::vector<Profile> parseProfiles(NSArray<NSDictionary*>* arr) {
    std::vector<Profile> out;
    for (NSDictionary* p in arr) {
        Profile pr;
        pr.id = nsString(p[@"id"]); pr.version = nsString(p[@"version"]);
        pr.build = nsString(p[@"build"]); pr.bundleId = nsString(p[@"bundle_id"]);
        pr.arch = nsString(p[@"arch"]); pr.sha256 = nsString(p[@"sha256"]);
        pr.uuid = nsString(p[@"uuid"]); pr.size = nsUint(p[@"size"]);
        NSDictionary* pages = p[@"pages"];
        if ([pages isKindOfClass:[NSDictionary class]]) {
            for (NSString* key in pages) {
                NSDictionary* ph = pages[key];
                if (![ph isKindOfClass:[NSDictionary class]]) continue;
                ProfilePage pp; pp.original = nsString(ph[@"original"]); pp.patched = nsString(ph[@"patched"]);
                pr.pages[atoi([key UTF8String])] = pp;
            }
        }
        NSDictionary* tws = p[@"tweaks"];
        if ([tws isKindOfClass:[NSDictionary class]]) {
            for (NSString* name in tws) {
                NSDictionary* tw = tws[name];
                if (![tw isKindOfClass:[NSDictionary class]]) continue;
                ProfileTweak pt;
                pt.page = int(nsUint(tw[@"page"]));
                pt.function = nsUint(tw[@"function"]);
                std::string targetHex = nsString(tw[@"target_hex"]);
                std::string tb = hexToStdString(ns(targetHex));
                pt.target.assign(tb.begin(), tb.end());
                pt.patchedPageHash = nsString(tw[@"patched_page_hash"]);
                NSArray* sites = tw[@"sites"];
                if ([sites isKindOfClass:[NSArray class]]) {
                    for (NSDictionary* s in sites) {
                        if (![s isKindOfClass:[NSDictionary class]]) continue;
                        ProfileSite ps;
                        ps.va = nsUint(s[@"va"]);
                        ps.fileOffset = nsUint(s[@"file_offset"]);
                        if (s[@"original_hex"]) {
                            std::string ob = hexToStdString(s[@"original_hex"]);
                            ps.hasOriginal = true;
                            ps.original.assign(ob.begin(), ob.end());
                        }
                        pt.sites.push_back(ps);
                    }
                }
                pr.tweaks[stdString(name)] = pt;
            }
        }
        out.push_back(pr);
    }
    return out;
}

// ---------------------------------------------------------------------------
// ZIP reader / raw-copy writer
// ---------------------------------------------------------------------------

struct ZipEntry {
    std::string name;
    uint16_t versionMadeBy = 0, versionNeeded = 0, flags = 0, method = 0;
    uint16_t modTime = 0, modDate = 0;
    uint32_t crc32 = 0, internalAttr = 0, externalAttr = 0;
    uint64_t compSize = 0, uncompSize = 0, localOffset = 0;
    std::vector<uint8_t> centralRaw;
};

class ZipArchive {
public:
    int fd = -1;
    std::string path;
    uint64_t fileSize = 0;
    std::vector<ZipEntry> entries;
    uint64_t cdOffset = 0, cdSize = 0;
    uint16_t entryCount = 0;
    std::vector<uint8_t> comment;

    ZipArchive() = default;
    ~ZipArchive() { if (fd >= 0) close(fd); }
    ZipArchive(const ZipArchive&) = delete;
    ZipArchive& operator=(const ZipArchive&) = delete;

    void open(const std::string& p) {
        path = p;
        fd = ::open(p.c_str(), O_RDONLY);
        if (fd < 0) throw PatchError("打开 IPA 失败");
        fileSize = fileSizeOfFd(fd);
        if (fileSize < 22) throw PatchError("ZIP 文件过短");
        size_t tailLen = size_t(std::min<uint64_t>(fileSize, 65557));
        std::vector<uint8_t> tail(tailLen);
        preadAll(fd, tail.data(), tailLen, fileSize - tailLen);
        ssize_t eocd = -1;
        for (ssize_t i = ssize_t(tailLen) - 22; i >= 0; i--) {
            if (rd32(tail.data(), size_t(i)) == 0x06054B50U) {
                uint16_t cl = rd16(tail.data(), size_t(i) + 20);
                if (size_t(i) + 22 + cl == tailLen) { eocd = i; break; }
            }
        }
        if (eocd < 0) throw PatchError("找不到 ZIP 结尾记录");
        const uint8_t* e = tail.data() + eocd;
        uint16_t disk = rd16(e, 4), cdDisk = rd16(e, 6);
        uint16_t nDisk = rd16(e, 8), nTotal = rd16(e, 10);
        uint64_t cds = rd32(e, 12), cdo = rd32(e, 16);
        uint16_t cl = rd16(e, 20);
        if (disk != 0 || cdDisk != 0 || nDisk != nTotal || cds == 0xFFFFFFFFULL || cdo == 0xFFFFFFFFULL ||
            nTotal == 0xFFFF || cds + cdo > fileSize) {
            throw PatchError("当前仅支持标准 ZIP（遇到 ZIP64 或分卷）");
        }
        entryCount = nTotal; cdSize = cds; cdOffset = cdo;
        if (cl) {
            const uint8_t* cp = e + 22;
            comment.assign(cp, cp + cl);
        }
        std::vector<uint8_t> cd(cdSize);
        preadAll(fd, cd.data(), cd.size(), cdOffset);
        size_t pos = 0;
        for (uint16_t i = 0; i < entryCount; i++) {
            if (pos + 46 > cd.size() || rd32(cd.data(), pos) != 0x02014B50U)
                throw PatchError("ZIP 中央目录损坏");
            uint16_t nl = rd16(cd.data(), pos + 28);
            uint16_t el = rd16(cd.data(), pos + 30);
            uint16_t clen = rd16(cd.data(), pos + 32);
            if (pos + 46 + nl + el + clen > cd.size()) throw PatchError("ZIP 中央目录越界");
            ZipEntry z;
            z.versionMadeBy = rd16(cd.data(), pos + 4);
            z.versionNeeded = rd16(cd.data(), pos + 6);
            z.flags = rd16(cd.data(), pos + 8);
            z.method = rd16(cd.data(), pos + 10);
            z.modTime = rd16(cd.data(), pos + 12);
            z.modDate = rd16(cd.data(), pos + 14);
            z.crc32 = rd32(cd.data(), pos + 16);
            z.compSize = rd32(cd.data(), pos + 20);
            z.uncompSize = rd32(cd.data(), pos + 24);
            z.externalAttr = rd32(cd.data(), pos + 38);
            z.localOffset = rd32(cd.data(), pos + 42);
            z.name.assign(reinterpret_cast<const char*>(cd.data() + pos + 46), nl);
            z.centralRaw.assign(cd.begin() + pos, cd.begin() + pos + 46 + nl + el + clen);
            if (z.compSize == 0xFFFFFFFFULL || z.uncompSize == 0xFFFFFFFFULL || z.localOffset == 0xFFFFFFFFULL)
                throw PatchError("当前仅支持标准 ZIP（条目不支持 ZIP64）");
            if (z.flags & 1U) throw PatchError("ZIP 条目已加密，无法处理");
            entries.push_back(z);
            pos += 46 + nl + el + clen;
        }
    }

    int findEntry(const std::string& name) const {
        for (size_t i = 0; i < entries.size(); i++) if (entries[i].name == name) return int(i);
        return -1;
    }
    std::vector<int> plistEntries() const {
        std::vector<int> out;
        for (size_t i = 0; i < entries.size(); i++) {
            const std::string& n = entries[i].name;
            if (n.rfind("Payload/", 0) != 0) continue;
            size_t slash = n.find('/', 8);
            if (slash == std::string::npos) continue;
            if (n.substr(slash) == "/Info.plist" && n.find(".app/Info.plist") != std::string::npos) out.push_back(int(i));
        }
        return out;
    }
    uint64_t localDataOffset(const ZipEntry& e, std::vector<uint8_t>* outExtra = nullptr) const {
        std::vector<uint8_t> h(30);
        preadAll(fd, h.data(), 30, e.localOffset);
        if (rd32(h.data(), 0) != 0x04034B50U) throw PatchError("ZIP 本地文件头损坏");
        uint16_t nl = rd16(h.data(), 26), el = rd16(h.data(), 28);
        if (outExtra) {
            outExtra->resize(el);
            if (el) preadAll(fd, outExtra->data(), el, e.localOffset + 30 + nl);
        }
        return e.localOffset + 30 + nl + el;
    }

    void extractEntryToFile(size_t idx, const std::string& outPath) const {
        const ZipEntry& e = entries[idx];
        uint64_t dataOff = localDataOffset(e);
        int out = ::open(outPath.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (out < 0) throw PatchError("无法创建临时主程序");
        try {
            uLong crc = crc32(0L, Z_NULL, 0);
            uint64_t totalOut = 0;
            if (e.method == 0) {
                if (e.compSize != e.uncompSize) throw PatchError("ZIP stored 条目大小不一致");
                std::array<uint8_t, 1 << 20> buf{};
                uint64_t rem = e.compSize, off = dataOff;
                while (rem) {
                    size_t n = size_t(std::min<uint64_t>(rem, buf.size()));
                    preadAll(fd, buf.data(), n, off);
                    writeAllFd(out, buf.data(), n);
                    crc = crc32(crc, buf.data(), uInt(n));
                    totalOut += n; rem -= n; off += n;
                }
            } else if (e.method == 8) {
                z_stream zs{};
                if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) throw PatchError("zlib inflate 初始化失败");
                uint64_t rem = e.compSize, inOff = dataOff;
                std::array<uint8_t, 1 << 20> inBuf{}, outBuf{};
                while (true) {
                    if (zs.avail_in == 0 && rem > 0) {
                        size_t n = size_t(std::min<uint64_t>(rem, inBuf.size()));
                        preadAll(fd, inBuf.data(), n, inOff);
                        zs.next_in = inBuf.data(); zs.avail_in = uInt(n);
                        rem -= n; inOff += n;
                    }
                    zs.next_out = outBuf.data(); zs.avail_out = uInt(outBuf.size());
                    int ret = inflate(&zs, rem == 0 && zs.avail_in == 0 ? Z_FINISH : Z_NO_FLUSH);
                    size_t produced = outBuf.size() - zs.avail_out;
                    if (produced) {
                        writeAllFd(out, outBuf.data(), produced);
                        crc = crc32(crc, outBuf.data(), uInt(produced));
                        totalOut += produced;
                    }
                    if (ret == Z_STREAM_END) break;
                    if (ret != Z_OK && ret != Z_BUF_ERROR) {
                        inflateEnd(&zs);
                        throw PatchError("ZIP deflate 解压失败");
                    }
                    if (rem == 0 && zs.avail_in == 0 && produced == 0) {
                        inflateEnd(&zs);
                        throw PatchError("ZIP deflate 数据不完整");
                    }
                }
                inflateEnd(&zs);
            } else {
                throw PatchError("主程序压缩方式不受支持");
            }
            if (totalOut != e.uncompSize) throw PatchError("ZIP 解压后大小不一致");
            if (uint32_t(crc) != e.crc32) throw PatchError("ZIP 解压后 CRC 不一致");
            close(out);
        } catch (...) {
            close(out);
            throw;
        }
    }

    std::vector<uint8_t> extractEntryToData(size_t idx) const {
        std::string tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                           [NSString stringWithFormat:@"mcbe-entry-%@", NSUUID.UUID.UUIDString]].UTF8String;
        try {
            extractEntryToFile(idx, tmp);
            int f = ::open(tmp.c_str(), O_RDONLY);
            if (f < 0) throw PatchError("读取临时 ZIP 条目失败");
            std::vector<uint8_t> out(size_t(fileSizeOfFd(f)));
            preadAll(f, out.data(), out.size(), 0);
            close(f);
            [[NSFileManager defaultManager] removeItemAtPath:ns(tmp) error:nil];
            return out;
        } catch (...) {
            [[NSFileManager defaultManager] removeItemAtPath:ns(tmp) error:nil];
            throw;
        }
    }

    void compressPatchedBinary(const std::string& inPath, const std::string& outPath,
                               uint64_t& uncompSize, uint32_t& crcOut) const {
        int in = ::open(inPath.c_str(), O_RDONLY);
        if (in < 0) throw PatchError("打开已补丁主程序失败");
        int out = ::open(outPath.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (out < 0) { close(in); throw PatchError("创建压缩临时文件失败"); }
        uncompSize = fileSizeOfFd(in);
        std::array<uint8_t, 1 << 20> inBuf{}, outBuf{};
        z_stream zs{};
        if (deflateInit2(&zs, 6, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            close(in); close(out); throw PatchError("zlib deflate 初始化失败");
        }
        uLong crc = crc32(0L, Z_NULL, 0);
        uint64_t remaining = uncompSize;
        try {
            while (remaining) {
                size_t n = size_t(std::min<uint64_t>(remaining, inBuf.size()));
                preadAll(in, inBuf.data(), n, uncompSize - remaining);
                remaining -= n;
                crc = crc32(crc, inBuf.data(), uInt(n));
                zs.next_in = inBuf.data(); zs.avail_in = uInt(n);
                int flush = remaining == 0 ? Z_FINISH : Z_NO_FLUSH;
                while (true) {
                    zs.next_out = outBuf.data(); zs.avail_out = uInt(outBuf.size());
                    int ret = deflate(&zs, flush);
                    size_t produced = outBuf.size() - zs.avail_out;
                    if (produced) writeAllFd(out, outBuf.data(), produced);
                    if (ret == Z_STREAM_END) break;
                    if (ret != Z_OK && ret != Z_BUF_ERROR) throw PatchError("deflate 失败");
                    if (zs.avail_in == 0 && flush == Z_NO_FLUSH) break;
                    if (ret == Z_BUF_ERROR && zs.avail_in == 0 && produced == 0) break;
                }
            }
            deflateEnd(&zs);
            crcOut = uint32_t(crc);
            close(in); close(out);
        } catch (...) {
            deflateEnd(&zs);
            close(in); close(out);
            throw;
        }
    }

    void writePatched(const std::string& outPath, size_t targetIdx,
                      const std::string& patchedBinaryPath) const {
        if (targetIdx >= entries.size()) throw PatchError("目标主程序条目无效");
        const ZipEntry& target = entries[targetIdx];
        std::string compTmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                               [NSString stringWithFormat:@"mcbe-comp-%@", NSUUID.UUID.UUIDString]].UTF8String;
        uint64_t uncompSize = 0; uint32_t crc = 0;
        compressPatchedBinary(patchedBinaryPath, compTmp, uncompSize, crc);
        uint64_t compSize = fileSizeOfPath(compTmp);

        std::vector<int> order(entries.size());
        for (size_t i = 0; i < entries.size(); i++) order[i] = int(i);
        std::sort(order.begin(), order.end(), [&](int a, int b) {
            return entries[a].localOffset < entries[b].localOffset;
        });
        std::vector<uint64_t> newOffsets(entries.size(), 0);
        std::vector<uint8_t> localExtra;
        localDataOffset(target, &localExtra);
        if (localExtra.size() >= 4) {
            // Remove ZIP64 extra field if the input packed one; this writer emits standard ZIP.
            std::vector<uint8_t> filtered;
            size_t p = 0;
            while (p + 4 <= localExtra.size()) {
                uint16_t id = rd16(localExtra.data(), p);
                uint16_t len = rd16(localExtra.data(), p + 2);
                if (p + 4 + len > localExtra.size()) break;
                if (id != 0x0001) filtered.insert(filtered.end(), localExtra.begin() + p, localExtra.begin() + p + 4 + len);
                p += 4 + len;
            }
            localExtra.swap(filtered);
        }

        std::string tmpOut = outPath + ".tmp-" + NSUUID.UUID.UUIDString.UTF8String;
        int out = ::open(tmpOut.c_str(), O_CREAT | O_TRUNC | O_RDWR, 0644);
        if (out < 0) { [[NSFileManager defaultManager] removeItemAtPath:ns(compTmp) error:nil]; throw PatchError("创建输出 IPA 临时文件失败"); }
        try {
            for (size_t t = 0; t < order.size(); t++) {
                int idx = order[t];
                const ZipEntry& e = entries[idx];
                uint64_t newOff = uint64_t(lseek(out, 0, SEEK_END));
                if (idx == int(targetIdx)) {
                    std::vector<uint8_t> h(30);
                    wr32(h.data(), 0, 0x04034B50U);
                    wr16(h.data(), 4, 20);
                    wr16(h.data(), 6, uint16_t(e.flags & ~uint16_t(0x0008)));
                    wr16(h.data(), 8, 8);
                    wr16(h.data(), 10, e.modTime);
                    wr16(h.data(), 12, e.modDate);
                    wr32(h.data(), 14, crc);
                    wr32(h.data(), 18, uint32_t(compSize));
                    wr32(h.data(), 22, uint32_t(uncompSize));
                    wr16(h.data(), 26, uint16_t(e.name.size()));
                    wr16(h.data(), 28, uint16_t(localExtra.size()));
                    writeAllFd(out, h.data(), h.size());
                    writeAllFd(out, e.name.data(), e.name.size());
                    if (!localExtra.empty()) writeAllFd(out, localExtra.data(), localExtra.size());
                    int cf = ::open(compTmp.c_str(), O_RDONLY);
                    if (cf < 0) throw PatchError("打开压缩临时文件失败");
                    copyRange(cf, 0, out, compSize);
                    close(cf);
                } else {
                    uint64_t start = e.localOffset;
                    uint64_t end = (t + 1 < order.size()) ? entries[order[t + 1]].localOffset : cdOffset;
                    if (start >= end || end > fileSize) throw PatchError("ZIP 本地条目范围错误");
                    copyRange(fd, start, out, end - start);
                }
                newOffsets[idx] = newOff;
            }
            uint64_t newCdOffset = uint64_t(lseek(out, 0, SEEK_END));
            uint64_t centralWritten = 0;
            for (size_t i = 0; i < entries.size(); i++) {
                const ZipEntry& e = entries[i];
                std::vector<uint8_t> raw = e.centralRaw;
                if (newOffsets[i] > 0xFFFFFFFFULL) throw PatchError("输出超过标准 ZIP 地址范围");
                wr32(raw.data(), 42, uint32_t(newOffsets[i]));
                if (int(i) == int(targetIdx)) {
                    wr16(raw.data(), 6, 20);
                    wr16(raw.data(), 8, uint16_t(e.flags & ~uint16_t(0x0008)));
                    wr16(raw.data(), 10, 8);
                    wr32(raw.data(), 16, crc);
                    wr32(raw.data(), 20, uint32_t(compSize));
                    wr32(raw.data(), 24, uint32_t(uncompSize));
                    uint32_t mode = (e.externalAttr >> 16) & 0xFFFFU;
                    if (!(mode & 0111U)) {
                        e.externalAttr; // keep compiler quiet about const in this branch
                        raw[38] = uint8_t(0x00); raw[39] = uint8_t(0x00);
                        // external attributes are little-endian at offset 38
                        wr32(raw.data(), 38, (rd32(raw.data(), 38) & 0xFFFFU) | (0x81EDU << 16));
                    }
                }
                writeAllFd(out, raw.data(), raw.size());
                centralWritten += raw.size();
            }
            uint8_t eocd[22] = {0};
            wr32(eocd, 0, 0x06054B50U);
            wr16(eocd, 4, 0); wr16(eocd, 6, 0);
            wr16(eocd, 8, entryCount); wr16(eocd, 10, entryCount);
            wr32(eocd, 12, uint32_t(centralWritten));
            wr32(eocd, 16, uint32_t(newCdOffset));
            wr16(eocd, 20, uint16_t(comment.size()));
            writeAllFd(out, eocd, 22);
            if (!comment.empty()) writeAllFd(out, comment.data(), comment.size());
            close(out);
            [[NSFileManager defaultManager] removeItemAtPath:ns(compTmp) error:nil];
            NSError* err = nil;
            [[NSFileManager defaultManager] removeItemAtPath:ns(outPath) error:nil];
            if (![[NSFileManager defaultManager] moveItemAtPath:ns(tmpOut) toPath:ns(outPath) error:&err])
                throw PatchError([err.localizedDescription UTF8String] ?: "保存输出 IPA 失败");
        } catch (...) {
            close(out);
            [[NSFileManager defaultManager] removeItemAtPath:ns(tmpOut) error:nil];
            [[NSFileManager defaultManager] removeItemAtPath:ns(compTmp) error:nil];
            throw;
        }
    }
};

// ---------------------------------------------------------------------------
// Analysis report / selection / validation
// ---------------------------------------------------------------------------

struct PageStatus { std::string actual, original, patched, state; };

struct Analysis {
    bool isIPA = false;
    std::string inputPath, kind;
    uint64_t inputSize = 0;
    std::string binaryPath, entryName;
    AppInfo info;
    SliceInfo slice;
    std::vector<Profile> profiles;
    std::optional<Profile> profile;
    bool profileMatched = false;
    std::vector<std::string> profileReasons;
    std::map<int, PageStatus> pageStatus;
    std::vector<ConstEvent> constEvents;
    TweakResult camProfile, camScan, delayProfile, delayScan;
    TweakResult camSelected, delaySelected;
    bool scanUsed = false;
};

static std::string pageState(const SliceInfo& sl, int page, const ProfilePage& pp) {
    auto h = sl.pageHash(page);
    if (!h) return "unknown";
    if (*h == pp.original) return "original";
    if (*h == pp.patched) return "patched";
    return "unknown";
}

static std::optional<Profile> matchProfile(const SliceInfo& sl, const AppInfo& info,
                                           const std::vector<Profile>& profiles,
                                           std::vector<std::string>& reasonsOut) {
    const Profile* best = nullptr; int bestScore = -1;
    for (const auto& pr : profiles) {
        if (!info.version.empty() && !pr.version.empty() && info.version != pr.version) continue;
        if (!info.build.empty() && !pr.build.empty() && info.build != pr.build) continue;
        if (!info.bundleId.empty() && !pr.bundleId.empty() && info.bundleId != pr.bundleId) continue;
        if (pr.size && sl.size != pr.size) continue;
        bool sha = !pr.sha256.empty() && sl.sha256 == pr.sha256;
        bool uuid = !pr.uuid.empty() && !sl.uuid.empty() && sl.uuid == pr.uuid;
        bool ver = !info.version.empty() && !pr.version.empty() && info.version == pr.version;
        bool build = !info.build.empty() && !pr.build.empty() && info.build == pr.build;
        int overlap = 0;
        for (const auto& kv : pr.pages) {
            auto h = sl.pageHash(kv.first);
            if (h && (*h == kv.second.original || *h == kv.second.patched)) overlap++;
        }
        if (!(sha || uuid || overlap)) continue;
        std::vector<std::string> reasons;
        int score = 0;
        if (sha) { reasons.push_back("sha256"); score += 100; }
        if (uuid) { reasons.push_back("uuid"); score += 50; }
        if (ver) { reasons.push_back("version"); score += 20; }
        if (build) { reasons.push_back("build"); score += 20; }
        if (overlap) { reasons.push_back("page_hash_overlap=" + std::to_string(overlap)); score += overlap * 10; }
        if (score > bestScore) { best = &pr; bestScore = score; reasonsOut = reasons; }
    }
    if (!best) return std::nullopt;
    return *best;
}

static std::vector<uint8_t> toVec(const std::vector<uint8_t>& v) { return v; }
static std::vector<uint8_t> toVec(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}
static std::vector<uint8_t> readCurrent(const SliceInfo& sl, uint64_t va, size_t n) {
    auto rel = sl.vmToFileOff(va);
    if (!rel || *rel + n > sl.size) return {};
    const uint8_t* p = sl.raw + sl.base + *rel;
    return std::vector<uint8_t>(p, p + n);
}

static TweakResult profileTweak(const Analysis& a, const std::string& tweak, const std::string& policy) {
    TweakResult out; out.source = "profile";
    if (!a.profile) { out.state = "not_found"; out.usable = false; return out; }
    if (tweak == "delay" && policy == "all") { out.state = "not_found"; out.usable = false; return out; }
    auto it = a.profile->tweaks.find(tweak);
    if (it == a.profile->tweaks.end()) { out.state = "not_found"; out.usable = false; return out; }
    const ProfileTweak& tw = it->second;
    auto psIt = a.pageStatus.find(tw.page);
    if (psIt == a.pageStatus.end()) {
        out.state = "unknown"; out.usable = false; out.notes.push_back("Profile 页状态缺失"); return out;
    }
    const PageStatus& ps = psIt->second;
    out.function = tw.function;
    if (ps.state == "unknown") {
        out.state = "unknown"; out.usable = false;
        out.notes.push_back("Profile 页 " + std::to_string(tw.page) + " 哈希未知，不能使用精确偏移");
        return out;
    }
    bool pagePatched = ps.state == "patched";
    for (const auto& s : tw.sites) {
        auto rel = a.slice.vmToFileOff(s.va);
        if (!rel || *rel != s.fileOffset) {
            out.state = "conflict"; out.usable = false;
            out.notes.push_back("site VA 与 Profile 不一致"); return out;
        }
        auto cur = readCurrent(a.slice, s.va, tw.target.size());
        if (cur.size() != tw.target.size()) {
            out.state = "conflict"; out.usable = false; out.notes.push_back("站点读取越界"); return out;
        }
        bool equalTarget = (cur == tw.target);
        Site site; site.va = s.va; site.fileOffset = s.fileOffset; site.sliceOffset = *rel;
        site.currentHex = hexBytes(cur); site.targetHex = hexBytes(tw.target);
        site.functionText = hex0x(tw.function); site.state = pagePatched ? "applied" : "unpatched";
        if (pagePatched) {
            if (!equalTarget) {
                out.state = "conflict"; out.usable = false;
                out.notes.push_back("页已按档案标记为已补丁，但站点字节不是目标值"); return out;
            }
        } else {
            if (equalTarget) {
                out.state = "conflict"; out.usable = false;
                out.notes.push_back("页为原始哈希，但站点已是目标值"); return out;
            }
            if (tweak == "delay" && s.hasOriginal && cur != s.original) {
                out.state = "conflict"; out.usable = false;
                out.notes.push_back("页为原始哈希，但站点字节与 Profile 原始指令不一致"); return out;
            }
            Change ch; ch.tweak = tweak; ch.va = s.va; ch.sliceOffset = *rel; ch.fileOffset = s.fileOffset;
            ch.before = cur; ch.after = tw.target; ch.source = "profile"; ch.kind = tweak + "_profile";
            out.changes.push_back(ch);
        }
        out.sites.push_back(site);
    }
    out.state = pagePatched ? "applied" : "ready";
    out.usable = true;
    return out;
}

static TweakResult scanTweak(const Analysis& a, const std::string& tweak, const std::string& policy) {
    if (tweak == "delay") return detectDelayScan(CodeImage{const_cast<uint8_t*>(a.slice.raw + a.slice.base + a.slice.textOff), size_t(a.slice.textSize), a.slice.textVa, a.slice.textOff, &a.slice.functionStarts}, a.constEvents, policy);
    return detectCamScan(CodeImage{const_cast<uint8_t*>(a.slice.raw + a.slice.base + a.slice.textOff), size_t(a.slice.textSize), a.slice.textVa, a.slice.textOff, &a.slice.functionStarts}, a.constEvents);
}

static void attachScanSub(TweakResult& primary, TweakResult& scan) {
    // Analysis owns the scan object; store a pointer that is valid while Analysis lives.
    primary.scanSub = &scan;
}

struct PreparedInput {
    bool isIPA = false;
    std::string inputPath, kind, binaryPath, entryName;
    uint64_t inputSize = 0;
    AppInfo info;
    TempDir tmp;
    std::unique_ptr<ZipArchive> zip;
    size_t mainEntryIndex = size_t(-1);
};

static Analysis analyzeBinary(const std::string& binaryPath, const PreparedInput* prep,
                              const std::vector<Profile>& profiles, const std::string& delayPolicy,
                              bool inspectMode) {
    Analysis a;
    a.binaryPath = binaryPath;
    a.profiles = profiles;
    NSData* data = [NSData dataWithContentsOfFile:ns(binaryPath)
                                          options:NSDataReadingMappedIfSafe error:nil];
    if (!data) throw PatchError("读取主程序失败");
    auto sl = selectArm64Slice(data);
    a.slice = *sl;
    if (prep) {
        a.isIPA = prep->isIPA;
        a.inputPath = prep->inputPath;
        a.inputSize = prep->inputSize;
        a.kind = prep->kind;
        a.entryName = prep->entryName;
        a.info = prep->info;
    } else {
        a.info = {};
    }
    // Match profile
    a.profile = matchProfile(a.slice, a.info, profiles, a.profileReasons);
    a.profileMatched = a.profile.has_value();
    if (a.profile) {
        for (const auto& kv : a.profile->pages) {
            PageStatus ps;
            auto h = a.slice.pageHash(kv.first);
            ps.actual = h.value_or("");
            ps.original = kv.second.original; ps.patched = kv.second.patched;
            ps.state = pageState(a.slice, kv.first, kv.second);
            a.pageStatus[kv.first] = ps;
        }
    }
    CodeImage code;
    code.text = a.slice.raw + a.slice.base + a.slice.textOff;
    code.textSize = size_t(a.slice.textSize);
    code.textVa = a.slice.textVa;
    code.textFileOff = a.slice.textOff;
    code.starts = &a.slice.functionStarts;
    a.constEvents = scanConstantEvents(code);

    if (a.profile) {
        a.camProfile = profileTweak(a, "cam", delayPolicy);
        a.delayProfile = profileTweak(a, "delay", delayPolicy);
    } else {
        a.camProfile = TweakResult{}; a.delayProfile = TweakResult{};
    }
    a.camScan = detectCamScan(code, a.constEvents);
    a.delayScan = detectDelayScan(code, a.constEvents, delayPolicy);

    auto choose = [&](TweakResult& prof, TweakResult& scan, TweakResult& selected, const std::string& tweak) {
        if (tweak == "delay" && delayPolicy == "all") {
            selected = scan; a.scanUsed = true; return;
        }
        if (prof.source == "profile" && prof.state == "conflict") {
            selected = prof; return;
        }
        if (prof.source == "profile" && prof.usable) {
            selected = prof; return;
        }
        selected = scan; a.scanUsed = true;
    };
    choose(a.camProfile, a.camScan, a.camSelected, "cam");
    choose(a.delayProfile, a.delayScan, a.delaySelected, "delay");
    if (inspectMode) {
        // Attach scan details for UI diagnostics only on the final report copy.
        a.camProfile.scanSub = &a.camScan;
        a.delayProfile.scanSub = &a.delayScan;
    }
    return a;
}

static NSMutableDictionary* siteDict(const Site& s) {
    NSMutableDictionary* d = [NSMutableDictionary dictionary];
    d[@"va"] = ns(hex0x(s.va));
    d[@"file_offset"] = ns(hex0x(s.fileOffset));
    d[@"slice_offset"] = ns(hex0x(s.sliceOffset));
    d[@"state"] = ns(s.state);
    d[@"instruction"] = ns(s.instruction);
    d[@"current_hex"] = ns(s.currentHex);
    d[@"target_hex"] = ns(s.targetHex);
    if (!s.group.empty()) d[@"group"] = ns(s.group);
    if (!s.functionText.empty()) d[@"function"] = ns(s.functionText);
    if (s.reference) d[@"reference"] = @YES;
    if (s.constAfterCall) d[@"const_after_call"] = @YES;
    if (!s.vtableOffset.empty()) d[@"vtable_offset"] = ns(s.vtableOffset);
    if (!s.callTarget.empty()) d[@"call_target"] = ns(s.callTarget);
    return d;
}
static NSArray* sitesArray(const std::vector<Site>& v) {
    NSMutableArray* a = [NSMutableArray arrayWithCapacity:v.size()];
    for (const auto& s : v) [a addObject:siteDict(s)];
    return a;
}
static NSDictionary* tweakDict(const TweakResult& r, bool inspect) {
    NSMutableDictionary* d = [NSMutableDictionary dictionary];
    d[@"source"] = ns(r.source);
    d[@"state"] = ns(r.state);
    d[@"usable"] = @(r.usable);
    if (r.function) d[@"function"] = ns(hex0x(*r.function));
    if (!r.functionCandidates.empty()) {
        NSMutableArray* a = [NSMutableArray array];
        for (auto x : r.functionCandidates) [a addObject:ns(hex0x(x))];
        d[@"function_candidates"] = a;
    }
    if (!r.sites.empty()) d[@"sites"] = sitesArray(r.sites);
    if (!r.candidates.empty()) d[@"candidates"] = sitesArray(r.candidates);
    if (!r.referenceCandidates.empty()) d[@"reference_candidates"] = sitesArray(r.referenceCandidates);
    if (!r.changes.empty()) {
        NSMutableArray* a = [NSMutableArray array];
        for (const auto& c : r.changes) {
            NSMutableDictionary* cd = [NSMutableDictionary dictionary];
            cd[@"tweak"] = ns(c.tweak); cd[@"kind"] = ns(c.kind); cd[@"source"] = ns(c.source);
            cd[@"va"] = ns(hex0x(c.va)); cd[@"slice_offset"] = ns(hex0x(c.sliceOffset));
            cd[@"file_offset"] = ns(hex0x(c.fileOffset));
            cd[@"before_hex"] = ns(hexBytes(c.before)); cd[@"after_hex"] = ns(hexBytes(c.after));
            [a addObject:cd];
        }
        d[@"changes"] = a;
    }
    if (!r.notes.empty()) {
        NSMutableArray* a = [NSMutableArray array];
        for (const auto& n : r.notes) [a addObject:ns(n)];
        d[@"notes"] = a;
    }
    if (r.groupA >= 0) d[@"groups"] = @{@"A": @(r.groupA), @"B": @(r.groupB)};
    if (inspect && r.scanSub) d[@"scan"] = tweakDict(*r.scanSub, false);
    return d;
}

static NSMutableDictionary* baseReport(const Analysis& a, const std::string& command, const std::string& delayPolicy) {
    NSMutableDictionary* report = [NSMutableDictionary dictionary];
    report[@"tool"] = @"MCBETweaksPatcher";
    report[@"command"] = ns(command);
    report[@"ok"] = @YES;
    report[@"input"] = @{@"path": ns(a.inputPath), @"kind": ns(a.kind), @"size": @(a.inputSize)};
    report[@"binary"] = @{
        @"entry": nsOptional(a.entryName),
        @"slice_base": ns(hex0x(a.slice.base)),
        @"slice_size": @(a.slice.size),
        @"sha256": ns(a.slice.sha256),
        @"arch": ns(a.slice.arch),
        @"uuid": ns(a.slice.uuid),
        @"text_va": ns(hex0x(a.slice.textVa)),
        @"text_size": @(a.slice.textSize),
        @"text_file_offset": ns(hex0x(a.slice.textOff)),
        @"encrypted": @(a.slice.cryptid != 0),
        @"cryptid": @(a.slice.cryptid),
        @"function_starts": @(a.slice.functionStarts.size()),
        @"minos": ns(a.slice.minos),
        @"sdk": ns(a.slice.sdk),
    };
    report[@"version"] = @{
        @"version": ns(a.info.version), @"build": ns(a.info.build),
        @"bundle_id": ns(a.info.bundleId), @"plist": ns(a.info.plistName),
    };
    NSMutableDictionary* prof = [NSMutableDictionary dictionary];
    prof[@"matched"] = @(a.profileMatched);
    prof[@"id"] = a.profile ? ns(a.profile->id) : @"";
    NSMutableArray* reasons = [NSMutableArray array];
    for (const auto& s : a.profileReasons) [reasons addObject:ns(s)];
    prof[@"reasons"] = reasons;
    NSMutableDictionary* ph = [NSMutableDictionary dictionary];
    for (const auto& kv : a.pageStatus) {
        ph[[NSString stringWithFormat:@"%d", kv.first]] = @{
            @"actual": ns(kv.second.actual), @"original": ns(kv.second.original),
            @"patched": ns(kv.second.patched), @"state": ns(kv.second.state),
        };
    }
    prof[@"page_hashes"] = ph;
    report[@"profile"] = prof;
    report[@"item_policy"] = ns(delayPolicy);
    report[@"scan_used"] = @(a.scanUsed);
    report[@"errors"] = [NSMutableArray array];
    report[@"warnings"] = [NSMutableArray array];
    return report;
}

static NSMutableDictionary* reportFromAnalysis(const Analysis& a, const std::string& command,
                                               bool inspectMode, const std::string& delayPolicy) {
    NSMutableDictionary* report = baseReport(a, command, delayPolicy);
    report[@"tweaks"] = @{
        @"cam": tweakDict(a.camSelected, inspectMode),
        @"delay": tweakDict(a.delaySelected, inspectMode),
    };
    NSMutableArray* planned = [NSMutableArray array];
    for (const TweakResult* r : {&a.camSelected, &a.delaySelected}) {
        for (const auto& c : r->changes) {
            NSMutableDictionary* cd = [NSMutableDictionary dictionary];
            cd[@"tweak"] = ns(c.tweak); cd[@"kind"] = ns(c.kind); cd[@"source"] = ns(c.source);
            cd[@"va"] = ns(hex0x(c.va)); cd[@"file_offset"] = ns(hex0x(c.fileOffset));
            cd[@"before_hex"] = ns(hexBytes(c.before)); cd[@"after_hex"] = ns(hexBytes(c.after));
            [planned addObject:cd];
        }
    }
    report[@"planned_changes"] = planned;
    report[@"output"] = NSNull.null;
    return report;
}

// ---------------------------------------------------------------------------
// File preparation and patching
// ---------------------------------------------------------------------------

static NSDictionary* parsePlistData(NSData* data, NSString* plistName) {
    if (!data) return nil;
    NSError* err = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:&err];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    return (NSDictionary*)obj;
}

static std::unique_ptr<PreparedInput> prepareInput(const std::string& inputPath, bool needBinaryCopy) {
    auto p = std::make_unique<PreparedInput>();
    p->inputPath = inputPath;
    p->inputSize = fileSizeOfPath(inputPath);
    int fd = ::open(inputPath.c_str(), O_RDONLY);
    if (fd < 0) throw PatchError("打开输入失败");
    uint8_t magic[4] = {0};
    if (pread(fd, magic, 4, 0) != 4) { close(fd); throw PatchError("读取输入头失败"); }
    close(fd);
    bool isZip = (rd32(magic, 0) == 0x04034B50U) || (rd32(magic, 0) == 0x06054B50U) ||
                 (rd32(magic, 0) == 0x02014B50U);
    if (!isZip && strstr(inputPath.c_str(), ".ipa")) isZip = true;

    if (isZip) {
        p->isIPA = true; p->kind = "ipa";
        p->zip = std::make_unique<ZipArchive>();
        p->zip->open(inputPath);
        auto plistIdxs = p->zip->plistEntries();
        if (plistIdxs.empty()) throw PatchError("IPA 中找不到 Payload/*.app/Info.plist");
        size_t chosenPlist = plistIdxs[0];
        NSDictionary* chosenDict = nil;
        for (int idx : plistIdxs) {
            auto bytes = p->zip->extractEntryToData(size_t(idx));
            NSData* d = [NSData dataWithBytes:bytes.data() length:bytes.size()];
            NSDictionary* dict = parsePlistData(d, ns(p->zip->entries[idx].name));
            if (!dict) continue;
            NSString* bid = dict[@"CFBundleIdentifier"];
            if ([bid isEqualToString:@"com.mojang.minecraftpe"] || chosenDict == nil) {
                chosenPlist = size_t(idx); chosenDict = dict;
                if ([bid isEqualToString:@"com.mojang.minecraftpe"]) break;
            }
        }
        if (!chosenDict) throw PatchError("IPA Info.plist 解析失败");
        p->info.plistName = p->zip->entries[chosenPlist].name;
        p->info.version = nsString(chosenDict[@"CFBundleShortVersionString"]);
        p->info.build = nsString(chosenDict[@"CFBundleVersion"]);
        p->info.bundleId = nsString(chosenDict[@"CFBundleIdentifier"]);
        p->info.executable = nsString(chosenDict[@"CFBundleExecutable"]);
        if (p->info.executable.empty()) throw PatchError("Info.plist 缺少 CFBundleExecutable");
        const std::string& pn = p->zip->entries[chosenPlist].name;
        size_t slash = pn.find('/', 8);
        std::string appdir = pn.substr(8, slash - 8); // after "Payload/"
        std::string entry = "Payload/" + appdir + "/" + p->info.executable;
        int idx = p->zip->findEntry(entry);
        if (idx < 0) {
            for (size_t i = 0; i < p->zip->entries.size(); i++) {
                const auto& n = p->zip->entries[i].name;
                if (n.rfind("Payload/" + appdir + "/", 0) == 0 &&
                    n.substr(n.find_last_of('/') + 1) == p->info.executable) {
                    idx = int(i); entry = n; break;
                }
            }
        }
        if (idx < 0) throw PatchError("IPA 中找不到主程序");
        p->mainEntryIndex = size_t(idx);
        p->entryName = entry;
        p->binaryPath = p->tmp.file("minecraftpe");
        p->zip->extractEntryToFile(size_t(idx), p->binaryPath);
    } else {
        p->isIPA = false; p->kind = "macho";
        // find sibling Info.plist
        NSString* parent = [ns(inputPath) stringByDeletingLastPathComponent];
        NSArray* candidates = @[[parent stringByAppendingPathComponent:@"Info.plist"],
                                [[parent stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"Info.plist"]];
        for (NSString* cp in candidates) {
            if ([[NSFileManager defaultManager] fileExistsAtPath:cp]) {
                NSData* d = [NSData dataWithContentsOfFile:cp];
                NSDictionary* dict = parsePlistData(d, cp);
                if (dict) {
                    p->info.plistName = cp.UTF8String;
                    p->info.version = nsString(dict[@"CFBundleShortVersionString"]);
                    p->info.build = nsString(dict[@"CFBundleVersion"]);
                    p->info.bundleId = nsString(dict[@"CFBundleIdentifier"]);
                    p->info.executable = nsString(dict[@"CFBundleExecutable"]);
                    break;
                }
            }
        }
        if (needBinaryCopy) {
            p->binaryPath = p->tmp.file("minecraftpe");
            copyWholeFile(inputPath, p->binaryPath);
        } else {
            p->binaryPath = inputPath;
        }
    }
    return p;
}

static std::string sha256FileChunked(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) throw PatchError("打开输出文件失败");
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx);
    std::array<uint8_t, 1 << 20> buf{};
    uint64_t off = 0, size = 0;
    try {
        size = fileSizeOfFd(fd);
        while (off < size) {
            size_t n = size_t(std::min<uint64_t>(size - off, buf.size()));
            preadAll(fd, buf.data(), n, off);
            CC_SHA256_Update(&ctx, buf.data(), (CC_LONG)n);
            off += n;
        }
        close(fd);
    } catch (...) { close(fd); throw; }
    unsigned char h[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(h, &ctx);
    return hexBytes(h, CC_SHA256_DIGEST_LENGTH);
}

static uint64_t copyOffsetForChange(const Analysis& a, const Change& c) {
    return a.slice.base + c.fileOffset;
}

static std::vector<uint8_t> readFromTemp(const std::string& path, uint64_t off, size_t n) {
    return readFileRange(path, off, n);
}

static void addStringArray(NSMutableArray* arr, const std::vector<std::string>& v) {
    for (const auto& s : v) [arr addObject:ns(s)];
}

static NSString* profilePageHash(const Analysis& a, const std::string& tweak) {
    if (!a.profile) return @"";
    auto it = a.profile->tweaks.find(tweak);
    if (it == a.profile->tweaks.end()) return @"";
    if (!it->second.patchedPageHash.empty()) return ns(it->second.patchedPageHash);
    auto pit = a.profile->pages.find(it->second.page);
    if (pit != a.profile->pages.end()) return ns(pit->second.patched);
    return @"";
}

static void validateSelection(const Analysis& a, NSMutableDictionary* report,
                              const std::string& delayPolicy, bool inspectMode,
                              std::vector<Change>& allChanges, std::vector<std::string>& errors) {
    auto addErr = [&](const std::string& s) { errors.push_back(s); };
    auto process = [&](const TweakResult& r, const std::string& name) {
        if (r.source == "profile" && r.state == "conflict") {
            for (const auto& n : r.notes) addErr(name + ": " + n);
            if (r.notes.empty()) addErr(name + ": Profile 冲突");
            return;
        }
        if (r.source == "profile" && !r.usable) {
            for (const auto& n : r.notes) addErr(name + ": " + n);
            if (r.notes.empty()) addErr(name + ": Profile 不可用");
            return;
        }
        if (r.state == "ambiguous") { for (const auto& n : r.notes) addErr(name + ": " + n); if (r.notes.empty()) addErr(name + ": 扫描歧义"); return; }
        if (r.state == "not_found") { for (const auto& n : r.notes) addErr(name + ": " + n); if (r.notes.empty()) addErr(name + ": 未找到候选"); return; }
        if (r.state == "conflict") { for (const auto& n : r.notes) addErr(name + ": " + n); if (r.notes.empty()) addErr(name + ": 结构冲突"); return; }
        if (name == "cam" && r.state == "partial") { addErr("cam: 槽位部分为 NOP、部分为写指令"); return; }
        for (const auto& c : r.changes) allChanges.push_back(c);
    };
    process(a.camSelected, "cam");
    process(a.delaySelected, "delay");
}

static NSMutableDictionary* patchAnalysis(const Analysis& a, const std::string& outputPath,
                                          const std::string& delayPolicy, bool inspectMode,
                                          void (^progress)(NSString*)) {
    NSMutableDictionary* report = reportFromAnalysis(a, "patch", inspectMode, delayPolicy);
    std::vector<std::string> errors;
    if (a.slice.cryptid != 0) errors.push_back("主程序 Mach-O 处于加密状态");
    std::vector<Change> changes;
    validateSelection(a, report, delayPolicy, inspectMode, changes, errors);
    if (!errors.empty()) {
        report[@"ok"] = @NO;
        NSMutableArray* arr = [NSMutableArray array];
        for (const auto& e : errors) [arr addObject:ns(e)];
        report[@"errors"] = arr;
        return report;
    }
    // validate absolute ranges and current bytes
    std::sort(changes.begin(), changes.end(), [](const Change& x, const Change& y) {
        return x.fileOffset < y.fileOffset;
    });
    uint64_t binSize = fileSizeOfPath(a.binaryPath);
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const auto& c : changes) {
        uint64_t absOff = copyOffsetForChange(a, c);
        if (absOff + c.before.size() > binSize) { errors.push_back("补丁地址越界"); continue; }
        if (absOff % 4) errors.push_back("补丁地址未按 4 字节对齐");
        for (const auto& rg : ranges) {
            uint64_t e = absOff + c.before.size();
            if (!(e <= rg.first || absOff >= rg.second)) errors.push_back("补丁范围重叠");
        }
        ranges.push_back({absOff, absOff + c.before.size()});
        auto cur = readFromTemp(a.binaryPath, absOff, c.before.size());
        if (cur != c.before) errors.push_back("改前字节不匹配: " + hex0x(c.fileOffset));
    }
    if (!errors.empty()) {
        report[@"ok"] = @NO;
        NSMutableArray* arr = [NSMutableArray array];
        for (const auto& e : errors) [arr addObject:ns(e)];
        report[@"errors"] = arr;
        return report;
    }
    if (progress) progress(@"写入补丁字节...");
    uint64_t changedBytes = 0;
    for (const auto& c : changes) {
        uint64_t absOff = copyOffsetForChange(a, c);
        writeFileRange(a.binaryPath, absOff, c.after.data(), c.after.size());
        changedBytes += c.after.size();
    }
    // verify after bytes
    for (const auto& c : changes) {
        uint64_t absOff = copyOffsetForChange(a, c);
        auto cur = readFromTemp(a.binaryPath, absOff, c.after.size());
        if (cur != c.after) errors.push_back("补丁写入后校验失败");
    }
    // verify profile pages
    NSMutableDictionary* pageHashes = [NSMutableDictionary dictionary];
    auto checkPage = [&](const std::string& tweak, const TweakResult& r) {
        if (r.source != "profile" || !a.profile) return;
        auto it = a.profile->tweaks.find(tweak);
        if (it == a.profile->tweaks.end()) return;
        int page = it->second.page;
        std::string expected = it->second.patchedPageHash;
        if (expected.empty()) {
            auto pit = a.profile->pages.find(page);
            if (pit != a.profile->pages.end()) expected = pit->second.patched;
        }
        uint64_t off = a.slice.base + uint64_t(page) * kPageSize;
        if (off + kPageSize <= binSize) {
            auto pg = readFromTemp(a.binaryPath, off, kPageSize);
            std::string h = sha256Bytes(pg.data(), pg.size());
            pageHashes[[NSString stringWithFormat:@"%d", page]] = ns(h);
            if (!expected.empty() && h != expected) errors.push_back("页 " + std::to_string(page) + " 补丁后哈希与 Profile 不一致");
        } else {
            errors.push_back("页 " + std::to_string(page) + " 读取越界");
        }
    };
    checkPage("cam", a.camSelected);
    checkPage("delay", a.delaySelected);
    if (!errors.empty()) {
        report[@"ok"] = @NO;
        NSMutableArray* arr = [NSMutableArray array];
        for (const auto& e : errors) [arr addObject:ns(e)];
        report[@"errors"] = arr;
        return report;
    }
    // final bytes and output
    if (progress) progress(@"重新打包输出...");
    if (a.isIPA) {
        auto prep = prepareInput(a.inputPath, false);
        if (!prep->zip) throw PatchError("重新打开输入 IPA 失败");
        prep->zip->writePatched(outputPath, prep->mainEntryIndex, a.binaryPath);
    } else {
        copyWholeFile(a.binaryPath, outputPath);
    }
    report[@"ok"] = @YES;
    report[@"output"] = @{
        @"path": ns(outputPath), @"written": @YES,
        @"size": @(fileSizeOfPath(outputPath)), @"changed_bytes": @(changedBytes),
        @"changed_ranges": @(changes.size()),
        @"page_hashes": pageHashes,
        @"sha256": ns(sha256FileChunked(outputPath)),
    };
    return report;
}

// ---------------------------------------------------------------------------
// ObjC API
// ---------------------------------------------------------------------------

static NSDictionary* errorReport(const std::string& message) {
    return @{@"ok": @NO, @"errors": @[ns(message)]};
}

} // namespace

@implementation MCBEPatcher

+ (NSDictionary<NSString*, id> *)inspectPath:(NSString*)inputPath
                                 profilesPath:(nullable NSString*)profilesPath
                                     progress:(nullable void (^)(NSString*))progress {
    @autoreleasepool {
        try {
            if (progress) progress(@"读取输入...");
            auto profiles = parseProfiles(loadProfiles(profilesPath));
            auto prep = prepareInput(inputPath.UTF8String, false);
            if (progress) progress(@"解析 Mach-O...");
            auto a = analyzeBinary(prep->binaryPath, prep.get(), profiles, "reference", true);
            auto report = reportFromAnalysis(a, "detect", true, "reference");
            if (a.slice.cryptid != 0) report[@"warnings"] = @[@"主程序 Mach-O 处于加密状态"];
            if (progress) progress(@"完成");
            return report;
        } catch (const PatchError& e) {
            return errorReport(e.what());
        } catch (NSException* e) {
            return errorReport([[e reason] UTF8String] ?: "未知错误");
        } catch (...) {
            return errorReport("未知错误");
        }
    }
}

+ (NSDictionary<NSString*, id> *)patchPath:(NSString*)inputPath
                                outputPath:(NSString*)outputPath
                                    tweaks:(NSUInteger)mask
                                 delayAll:(BOOL)delayAll
                              profilesPath:(nullable NSString*)profilesPath
                                  progress:(nullable void (^)(NSString*))progress {
    @autoreleasepool {
        try {
            if (!(mask & 3)) throw PatchError("至少选择一项补丁");
            if (progress) progress(@"读取输入...");
            auto profiles = parseProfiles(loadProfiles(profilesPath));
            auto prep = prepareInput(inputPath.UTF8String, true);
            if (progress) progress(@"解析 Mach-O 并扫描 ARM64...");
            auto a = analyzeBinary(prep->binaryPath, prep.get(), profiles,
                                   delayAll ? "all" : "reference", false);
            if (!(mask & 1)) {
                a.camSelected = TweakResult{};
                a.camSelected.state = "skipped";
                a.camSelected.source = "skipped";
            }
            if (!(mask & 2)) {
                a.delaySelected = TweakResult{};
                a.delaySelected.state = "skipped";
                a.delaySelected.source = "skipped";
            }
            if (progress) progress(@"校验并应用补丁...");
            auto report = patchAnalysis(a, outputPath.UTF8String, delayAll ? "all" : "reference", false, progress);
            if (progress) progress(@"完成");
            return report;
        } catch (const PatchError& e) {
            return errorReport(e.what());
        } catch (NSException* e) {
            return errorReport([[e reason] UTF8String] ?: "未知错误");
        } catch (...) {
            return errorReport("未知错误");
        }
    }
}

@end

NS_ASSUME_NONNULL_END
