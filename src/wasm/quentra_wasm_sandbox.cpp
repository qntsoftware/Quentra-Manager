#include "quentra_wasm_sandbox.hpp"
#include "quentra_wasm_bytes.hpp"

#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <vector>

namespace quentra_mgr {

namespace {

constexpr size_t WASM_KEY_OFFSET    = 0u;
constexpr size_t WASM_TAG_OFFSET    = 128u;
constexpr size_t WASM_IN_OFFSET     = 256u;
constexpr size_t WASM_OUT_OFFSET    = 32768u;
constexpr size_t WASM_MAX_PAYLOAD   = 32000u;
constexpr size_t WASM_MIN_MEM_BYTES = 131072u;
constexpr size_t WASM_PAGE_SIZE     = 65536u;
constexpr size_t WASM_MAX_STEPS     = 5000000u;
constexpr size_t WASM_MAX_DEPTH     = 64u;

struct WasmWipeGuard {
    WasmSandbox *sb;
    ~WasmWipeGuard() noexcept {
        if (sb != nullptr) {
            sb->wipe_memory();
        }
    }
};

struct FuncSig {
    std::vector<uint8_t> params;
    std::vector<uint8_t> results;
};

struct WasmVal {
    union {
        uint32_t u32;
        int32_t  s32;
        uint64_t u64;
        int64_t  s64;
    };
    WasmVal() noexcept : u64(0ULL) {}
    static WasmVal from_i32(int32_t v) noexcept {
        WasmVal w;
        w.s32 = v;
        return w;
    }
    static WasmVal from_u32(uint32_t v) noexcept {
        WasmVal w;
        w.u32 = v;
        return w;
    }
    static WasmVal from_u64(uint64_t v) noexcept {
        WasmVal w;
        w.u64 = v;
        return w;
    }
    static WasmVal from_s64(int64_t v) noexcept {
        WasmVal w;
        w.s64 = v;
        return w;
    }
};

struct Instr {
    uint8_t  op = 0u;
    bool     block_has_val = false;
    uint32_t u32_a = 0u;
    uint32_t u32_b = 0u;
    int64_t  s64_a = 0;
    size_t   else_pc = 0u;
    size_t   end_pc = 0u;
};

struct FuncBody {
    uint32_t type_idx = 0u;
    uint32_t extra_locals = 0u;
    std::vector<uint8_t> local_types;
    std::vector<Instr> code;
};

struct ControlFrame {
    uint8_t kind = 0u;
    bool    has_val = false;
    size_t  start_pc = 0u;
    size_t  end_pc = 0u;
    size_t  stack_base = 0u;
};

class ByteReader {
public:
    ByteReader(const uint8_t *data, size_t len) noexcept
        : data_(data), len_(len), pos_(0u) {}

    bool eof() const noexcept {
        return pos_ >= len_;
    }
    size_t pos() const noexcept {
        return pos_;
    }
    void set_pos(size_t p) noexcept {
        pos_ = p;
    }
    bool read_u8(uint8_t &out) noexcept {
        if (pos_ >= len_) {
            return false;
        }
        out = data_[pos_++];
        return true;
    }
    bool read_bytes(size_t n, const uint8_t *&out_ptr) noexcept {
        if (n > len_ - pos_) {
            return false;
        }
        out_ptr = data_ + pos_;
        pos_ += n;
        return true;
    }
    bool read_uleb32(uint32_t &out) noexcept {
        uint32_t result = 0u;
        uint32_t shift = 0u;
        for (int i = 0; i < 5; ++i) {
            uint8_t b = 0u;
            if (!read_u8(b)) {
                return false;
            }
            result |= static_cast<uint32_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0u) {
                out = result;
                return true;
            }
            shift += 7u;
        }
        return false;
    }
    bool read_sleb32(int32_t &out) noexcept {
        uint32_t result = 0u;
        uint32_t shift = 0u;
        uint8_t b = 0u;
        for (int i = 0; i < 5; ++i) {
            if (!read_u8(b)) {
                return false;
            }
            result |= static_cast<uint32_t>(b & 0x7Fu) << shift;
            shift += 7u;
            if ((b & 0x80u) == 0u) {
                if (shift < 32u && (b & 0x40u) != 0u) {
                    result |= (0xFFFFFFFFu << shift);
                }
                out = static_cast<int32_t>(result);
                return true;
            }
        }
        return false;
    }
    bool read_sleb64(int64_t &out) noexcept {
        uint64_t result = 0ULL;
        uint32_t shift = 0u;
        uint8_t b = 0u;
        for (int i = 0; i < 10; ++i) {
            if (!read_u8(b)) {
                return false;
            }
            result |= static_cast<uint64_t>(b & 0x7Fu) << shift;
            shift += 7u;
            if ((b & 0x80u) == 0u) {
                if (shift < 64u && (b & 0x40u) != 0u) {
                    result |= (0xFFFFFFFFFFFFFFFFULL << shift);
                }
                out = static_cast<int64_t>(result);
                return true;
            }
        }
        return false;
    }

private:
    const uint8_t *data_;
    size_t len_;
    size_t pos_;
};

uint64_t rotr64(uint64_t x, uint64_t n) noexcept {
    const unsigned int s = static_cast<unsigned int>(n & 63ULL);
    if (s == 0u) {
        return x;
    }
    return (x >> s) | (x << (64u - s));
}

bool decode_function_code(ByteReader &r, size_t body_end, FuncBody &fn) {
    std::vector<size_t> ctrl_stack;
    while (r.pos() < body_end) {
        uint8_t op = 0u;
        if (!r.read_u8(op)) {
            return false;
        }
        Instr ins{};
        ins.op = op;
        const size_t cur_idx = fn.code.size();

        switch (op) {
            case 0x02u:
            case 0x03u:
            case 0x04u: {
                uint8_t bt = 0u;
                if (!r.read_u8(bt)) {
                    return false;
                }
                ins.block_has_val = (bt != 0x40u);
                ins.else_pc = cur_idx;
                ctrl_stack.push_back(cur_idx);
                break;
            }
            case 0x05u: {
                if (ctrl_stack.empty()) {
                    return false;
                }
                const size_t open_idx = ctrl_stack.back();
                if (fn.code[open_idx].op != 0x04u) {
                    return false;
                }
                fn.code[open_idx].else_pc = cur_idx;
                ins.u32_a = static_cast<uint32_t>(open_idx);
                break;
            }
            case 0x0Bu: {
                if (!ctrl_stack.empty()) {
                    const size_t open_idx = ctrl_stack.back();
                    ctrl_stack.pop_back();
                    fn.code[open_idx].end_pc = cur_idx;
                    if (fn.code[open_idx].op == 0x04u && fn.code[open_idx].else_pc != open_idx) {
                        fn.code[fn.code[open_idx].else_pc].end_pc = cur_idx;
                    }
                }
                break;
            }
            case 0x0Cu:
            case 0x0Du:
            case 0x10u:
            case 0x20u:
            case 0x21u: {
                if (!r.read_uleb32(ins.u32_a)) {
                    return false;
                }
                break;
            }
            case 0x28u:
            case 0x29u:
            case 0x2Cu:
            case 0x2Du:
            case 0x30u:
            case 0x31u:
            case 0x36u:
            case 0x37u:
            case 0x3Au: {
                if (!r.read_uleb32(ins.u32_b) || !r.read_uleb32(ins.u32_a)) {
                    return false;
                }
                break;
            }
            case 0x41u: {
                int32_t v = 0;
                if (!r.read_sleb32(v)) {
                    return false;
                }
                ins.s64_a = static_cast<int64_t>(v);
                break;
            }
            case 0x42u: {
                if (!r.read_sleb64(ins.s64_a)) {
                    return false;
                }
                break;
            }
            case 0x0Fu:
            case 0x45u:
            case 0x46u:
            case 0x47u:
            case 0x48u:
            case 0x49u:
            case 0x4Au:
            case 0x4Fu:
            case 0x6Au:
            case 0x6Bu:
            case 0x6Cu:
            case 0x71u:
            case 0x72u:
            case 0x74u:
            case 0x7Cu:
            case 0x7Du:
            case 0x7Eu:
            case 0x83u:
            case 0x84u:
            case 0x86u:
            case 0x88u:
            case 0x8Au:
            case 0xADu:
                break;
            default:
                return false;
        }
        fn.code.push_back(ins);
    }
    return ctrl_stack.empty();
}

}

struct WasmSandbox::Impl {
    std::vector<FuncSig> types;
    std::vector<FuncBody> funcs;
    std::vector<uint8_t> memory;
    size_t imports_detected = 0u;
    uint32_t fn_seal_idx = UINT32_MAX;
    uint32_t fn_open_idx = UINT32_MAX;
    uint32_t fn_wipe_idx = UINT32_MAX;
    bool has_mem = false;
    bool initialized = false;
    std::mutex mtx;

    bool check_mem_bounds(uint32_t base, uint32_t offset, size_t width) const noexcept {
        const uint64_t addr = static_cast<uint64_t>(base) + static_cast<uint64_t>(offset);
        return addr <= memory.size() && width <= (memory.size() - static_cast<size_t>(addr));
    }

    bool execute_func(
        uint32_t func_idx,
        const std::vector<WasmVal> &args,
        std::vector<WasmVal> &out_results,
        size_t depth,
        size_t &steps_left
    ) noexcept {
        if (depth >= WASM_MAX_DEPTH || func_idx >= funcs.size()) {
            return false;
        }
        const FuncBody &fn = funcs[func_idx];
        if (fn.type_idx >= types.size()) {
            return false;
        }
        const FuncSig &sig = types[fn.type_idx];
        if (args.size() != sig.params.size()) {
            return false;
        }

        std::vector<WasmVal> locals(sig.params.size() + fn.extra_locals);
        for (size_t i = 0u; i < args.size(); ++i) {
            locals[i] = args[i];
        }

        std::vector<WasmVal> stack;
        stack.reserve(64u);
        std::vector<ControlFrame> ctrl;
        ctrl.reserve(16u);

        size_t pc = 0u;
        const size_t code_len = fn.code.size();

        while (pc < code_len) {
            if (steps_left == 0u) {
                return false;
            }
            --steps_left;

            const Instr &ins = fn.code[pc];
            switch (ins.op) {
                case 0x02u:
                case 0x03u: {
                    ctrl.push_back(ControlFrame{ins.op, ins.block_has_val, pc, ins.end_pc, stack.size()});
                    ++pc;
                    break;
                }
                case 0x04u: {
                    if (stack.empty()) {
                        return false;
                    }
                    const int32_t cond = stack.back().s32;
                    stack.pop_back();
                    if (cond != 0) {
                        ctrl.push_back(ControlFrame{0x04u, ins.block_has_val, pc, ins.end_pc, stack.size()});
                        ++pc;
                    } else if (ins.else_pc != pc) {
                        ctrl.push_back(ControlFrame{0x04u, ins.block_has_val, pc, ins.end_pc, stack.size()});
                        pc = ins.else_pc + 1u;
                    } else {
                        pc = ins.end_pc + 1u;
                    }
                    break;
                }
                case 0x05u: {
                    if (ctrl.empty()) {
                        return false;
                    }
                    const size_t end_pc = ctrl.back().end_pc;
                    ctrl.pop_back();
                    pc = end_pc + 1u;
                    break;
                }
                case 0x0Bu: {
                    if (ctrl.empty()) {
                        pc = code_len;
                    } else {
                        ctrl.pop_back();
                        ++pc;
                    }
                    break;
                }
                case 0x0Cu:
                case 0x0Du: {
                    bool take = true;
                    if (ins.op == 0x0Du) {
                        if (stack.empty()) {
                            return false;
                        }
                        take = (stack.back().s32 != 0);
                        stack.pop_back();
                    }
                    if (!take) {
                        ++pc;
                        break;
                    }
                    if (ins.u32_a > ctrl.size()) {
                        return false;
                    }
                    if (ins.u32_a == ctrl.size()) {
                        pc = code_len;
                        break;
                    }
                    const size_t target_idx = ctrl.size() - 1u - ins.u32_a;
                    const ControlFrame cf = ctrl[target_idx];
                    if (cf.kind == 0x03u) {
                        ctrl.resize(target_idx + 1u);
                        stack.resize(cf.stack_base);
                        pc = cf.start_pc + 1u;
                    } else {
                        WasmVal ret_v;
                        if (cf.has_val) {
                            if (stack.empty()) {
                                return false;
                            }
                            ret_v = stack.back();
                        }
                        ctrl.resize(target_idx);
                        stack.resize(cf.stack_base);
                        if (cf.has_val) {
                            stack.push_back(ret_v);
                        }
                        pc = cf.end_pc + 1u;
                    }
                    break;
                }
                case 0x0Fu: {
                    pc = code_len;
                    break;
                }
                case 0x10u: {
                    if (ins.u32_a >= funcs.size()) {
                        return false;
                    }
                    const uint32_t callee_type = funcs[ins.u32_a].type_idx;
                    if (callee_type >= types.size()) {
                        return false;
                    }
                    const size_t np = types[callee_type].params.size();
                    if (stack.size() < np) {
                        return false;
                    }
                    std::vector<WasmVal> cargs(np);
                    for (size_t i = np; i > 0u; --i) {
                        cargs[i - 1u] = stack.back();
                        stack.pop_back();
                    }
                    std::vector<WasmVal> cres;
                    if (!execute_func(ins.u32_a, cargs, cres, depth + 1u, steps_left)) {
                        return false;
                    }
                    for (const WasmVal &rv : cres) {
                        stack.push_back(rv);
                    }
                    ++pc;
                    break;
                }
                case 0x20u: {
                    if (ins.u32_a >= locals.size()) {
                        return false;
                    }
                    stack.push_back(locals[ins.u32_a]);
                    ++pc;
                    break;
                }
                case 0x21u: {
                    if (ins.u32_a >= locals.size() || stack.empty()) {
                        return false;
                    }
                    locals[ins.u32_a] = stack.back();
                    stack.pop_back();
                    ++pc;
                    break;
                }
                case 0x28u: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 4u)) return false;
                    uint32_t v = 0u;
                    std::memcpy(&v, memory.data() + base + ins.u32_a, 4u);
                    stack.push_back(WasmVal::from_u32(v));
                    ++pc;
                    break;
                }
                case 0x29u: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 8u)) return false;
                    uint64_t v = 0ULL;
                    std::memcpy(&v, memory.data() + base + ins.u32_a, 8u);
                    stack.push_back(WasmVal::from_u64(v));
                    ++pc;
                    break;
                }
                case 0x2Cu: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 1u)) return false;
                    const int8_t v = static_cast<int8_t>(memory[base + ins.u32_a]);
                    stack.push_back(WasmVal::from_i32(static_cast<int32_t>(v)));
                    ++pc;
                    break;
                }
                case 0x2Du: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 1u)) return false;
                    stack.push_back(WasmVal::from_u32(static_cast<uint32_t>(memory[base + ins.u32_a])));
                    ++pc;
                    break;
                }
                case 0x30u: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 1u)) return false;
                    const int8_t v = static_cast<int8_t>(memory[base + ins.u32_a]);
                    stack.push_back(WasmVal::from_s64(static_cast<int64_t>(v)));
                    ++pc;
                    break;
                }
                case 0x31u: {
                    if (stack.empty()) return false;
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 1u)) return false;
                    stack.push_back(WasmVal::from_u64(static_cast<uint64_t>(memory[base + ins.u32_a])));
                    ++pc;
                    break;
                }
                case 0x36u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t v = stack.back().u32;
                    stack.pop_back();
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 4u)) return false;
                    std::memcpy(memory.data() + base + ins.u32_a, &v, 4u);
                    ++pc;
                    break;
                }
                case 0x37u: {
                    if (stack.size() < 2u) return false;
                    const uint64_t v = stack.back().u64;
                    stack.pop_back();
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 8u)) return false;
                    std::memcpy(memory.data() + base + ins.u32_a, &v, 8u);
                    ++pc;
                    break;
                }
                case 0x3Au: {
                    if (stack.size() < 2u) return false;
                    const uint8_t v = static_cast<uint8_t>(stack.back().u32 & 0xFFu);
                    stack.pop_back();
                    const uint32_t base = stack.back().u32;
                    stack.pop_back();
                    if (!check_mem_bounds(base, ins.u32_a, 1u)) return false;
                    memory[base + ins.u32_a] = v;
                    ++pc;
                    break;
                }
                case 0x41u:
                    stack.push_back(WasmVal::from_i32(static_cast<int32_t>(ins.s64_a)));
                    ++pc;
                    break;
                case 0x42u:
                    stack.push_back(WasmVal::from_s64(ins.s64_a));
                    ++pc;
                    break;
                case 0x45u: {
                    if (stack.empty()) return false;
                    const uint32_t a = stack.back().u32;
                    stack.back() = WasmVal::from_i32(a == 0u ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x46u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    const uint32_t a = stack.back().u32;
                    stack.back() = WasmVal::from_i32(a == b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x47u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    const uint32_t a = stack.back().u32;
                    stack.back() = WasmVal::from_i32(a != b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x48u: {
                    if (stack.size() < 2u) return false;
                    const int32_t b = stack.back().s32; stack.pop_back();
                    const int32_t a = stack.back().s32;
                    stack.back() = WasmVal::from_i32(a < b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x49u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    const uint32_t a = stack.back().u32;
                    stack.back() = WasmVal::from_i32(a < b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x4Au: {
                    if (stack.size() < 2u) return false;
                    const int32_t b = stack.back().s32; stack.pop_back();
                    const int32_t a = stack.back().s32;
                    stack.back() = WasmVal::from_i32(a > b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x4Fu: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    const uint32_t a = stack.back().u32;
                    stack.back() = WasmVal::from_i32(a >= b ? 1 : 0);
                    ++pc;
                    break;
                }
                case 0x6Au: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    stack.back().u32 += b;
                    ++pc;
                    break;
                }
                case 0x6Bu: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    stack.back().u32 -= b;
                    ++pc;
                    break;
                }
                case 0x6Cu: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    stack.back().u32 *= b;
                    ++pc;
                    break;
                }
                case 0x71u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    stack.back().u32 &= b;
                    ++pc;
                    break;
                }
                case 0x72u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32; stack.pop_back();
                    stack.back().u32 |= b;
                    ++pc;
                    break;
                }
                case 0x74u: {
                    if (stack.size() < 2u) return false;
                    const uint32_t b = stack.back().u32 & 31u; stack.pop_back();
                    stack.back().u32 <<= b;
                    ++pc;
                    break;
                }
                case 0x7Cu: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 += b;
                    ++pc;
                    break;
                }
                case 0x7Du: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 -= b;
                    ++pc;
                    break;
                }
                case 0x7Eu: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 *= b;
                    ++pc;
                    break;
                }
                case 0x83u: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 &= b;
                    ++pc;
                    break;
                }
                case 0x84u: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 |= b;
                    ++pc;
                    break;
                }
                case 0x86u: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64 & 63ULL; stack.pop_back();
                    stack.back().u64 <<= b;
                    ++pc;
                    break;
                }
                case 0x88u: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64 & 63ULL; stack.pop_back();
                    stack.back().u64 >>= b;
                    ++pc;
                    break;
                }
                case 0x8Au: {
                    if (stack.size() < 2u) return false;
                    const uint64_t b = stack.back().u64; stack.pop_back();
                    stack.back().u64 = rotr64(stack.back().u64, b);
                    ++pc;
                    break;
                }
                case 0xADu: {
                    if (stack.empty()) return false;
                    stack.back().u64 = static_cast<uint64_t>(stack.back().u32);
                    ++pc;
                    break;
                }
                default:
                    return false;
            }
        }

        if (stack.size() < sig.results.size()) {
            return false;
        }
        out_results.clear();
        const size_t base = stack.size() - sig.results.size();
        for (size_t i = 0u; i < sig.results.size(); ++i) {
            out_results.push_back(stack[base + i]);
        }
        return true;
    }
};

WasmSandbox::WasmSandbox() noexcept : impl_(nullptr) {}

WasmSandbox::~WasmSandbox() noexcept {
    destroy();
}

quentra_status_t WasmSandbox::init(const uint8_t *wasm_bytes, size_t wasm_len) noexcept {
    try {
        destroy();
        auto impl = std::make_unique<Impl>();

        const uint8_t *bytes = (wasm_bytes != nullptr && wasm_len > 0u)
                                   ? wasm_bytes
                                   : quentra::QUENTRA_WASM_MODULE_BYTES;
        const size_t size = (wasm_bytes != nullptr && wasm_len > 0u)
                                ? wasm_len
                                : quentra::QUENTRA_WASM_MODULE_LEN;

        if (bytes == nullptr || size < 8u) {
            return QUENTRA_ERR_INVALID_ARG;
        }
        if (bytes[0] != 0x00u || bytes[1] != 0x61u || bytes[2] != 0x73u || bytes[3] != 0x6Du ||
            bytes[4] != 0x01u || bytes[5] != 0x00u || bytes[6] != 0x00u || bytes[7] != 0x00u) {
            return QUENTRA_ERR_INVALID_MAGIC;
        }

        ByteReader r(bytes, size);
        r.set_pos(8u);

        while (!r.eof()) {
            uint8_t sec_id = 0u;
            uint32_t sec_len = 0u;
            if (!r.read_u8(sec_id) || !r.read_uleb32(sec_len)) {
                return QUENTRA_ERR_INTERNAL;
            }
            const size_t sec_end = r.pos() + static_cast<size_t>(sec_len);
            if (sec_end > size) {
                return QUENTRA_ERR_TRUNCATED_PACKET;
            }

            if (sec_id == 1u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt)) return QUENTRA_ERR_INTERNAL;
                impl->types.resize(cnt);
                for (uint32_t i = 0u; i < cnt; ++i) {
                    uint8_t form = 0u;
                    uint32_t np = 0u;
                    if (!r.read_u8(form) || form != 0x60u || !r.read_uleb32(np)) {
                        return QUENTRA_ERR_INTERNAL;
                    }
                    impl->types[i].params.resize(np);
                    for (uint32_t j = 0u; j < np; ++j) {
                        if (!r.read_u8(impl->types[i].params[j])) return QUENTRA_ERR_INTERNAL;
                    }
                    uint32_t nr = 0u;
                    if (!r.read_uleb32(nr)) return QUENTRA_ERR_INTERNAL;
                    impl->types[i].results.resize(nr);
                    for (uint32_t j = 0u; j < nr; ++j) {
                        if (!r.read_u8(impl->types[i].results[j])) return QUENTRA_ERR_INTERNAL;
                    }
                }
            } else if (sec_id == 2u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt)) return QUENTRA_ERR_INTERNAL;
                impl->imports_detected = cnt;
                if (cnt != 0u) {
                    return QUENTRA_ERR_STATE_INVALID;
                }
            } else if (sec_id == 3u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt)) return QUENTRA_ERR_INTERNAL;
                impl->funcs.resize(cnt);
                for (uint32_t i = 0u; i < cnt; ++i) {
                    if (!r.read_uleb32(impl->funcs[i].type_idx)) return QUENTRA_ERR_INTERNAL;
                }
            } else if (sec_id == 5u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt) || cnt != 1u) return QUENTRA_ERR_STATE_INVALID;
                uint8_t flags = 0u;
                uint32_t init_pages = 0u;
                uint32_t max_pages = 0u;
                if (!r.read_u8(flags) || !r.read_uleb32(init_pages)) return QUENTRA_ERR_INTERNAL;
                if ((flags & 1u) != 0u) {
                    if (!r.read_uleb32(max_pages)) return QUENTRA_ERR_INTERNAL;
                }
                if (init_pages == 0u || init_pages > 16u) return QUENTRA_ERR_OVERFLOW;
                impl->memory.assign(static_cast<size_t>(init_pages) * WASM_PAGE_SIZE, 0u);
                impl->has_mem = true;
            } else if (sec_id == 7u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt)) return QUENTRA_ERR_INTERNAL;
                for (uint32_t i = 0u; i < cnt; ++i) {
                    uint32_t nlen = 0u;
                    const uint8_t *nptr = nullptr;
                    uint8_t kind = 0u;
                    uint32_t idx = 0u;
                    if (!r.read_uleb32(nlen) || !r.read_bytes(nlen, nptr) ||
                        !r.read_u8(kind) || !r.read_uleb32(idx)) {
                        return QUENTRA_ERR_INTERNAL;
                    }
                    const std::string name(reinterpret_cast<const char *>(nptr), nlen);
                    if (kind == 0u) {
                        if (name == "quentra_wasm_seal") impl->fn_seal_idx = idx;
                        else if (name == "quentra_wasm_open") impl->fn_open_idx = idx;
                        else if (name == "quentra_wasm_wipe") impl->fn_wipe_idx = idx;
                    }
                }
            } else if (sec_id == 10u) {
                uint32_t cnt = 0u;
                if (!r.read_uleb32(cnt) || cnt != impl->funcs.size()) {
                    return QUENTRA_ERR_INTERNAL;
                }
                for (uint32_t i = 0u; i < cnt; ++i) {
                    uint32_t bsize = 0u;
                    if (!r.read_uleb32(bsize)) return QUENTRA_ERR_INTERNAL;
                    const size_t body_end = r.pos() + static_cast<size_t>(bsize);
                    if (body_end > sec_end) return QUENTRA_ERR_TRUNCATED_PACKET;
                    uint32_t lcnt = 0u;
                    if (!r.read_uleb32(lcnt)) return QUENTRA_ERR_INTERNAL;
                    for (uint32_t l = 0u; l < lcnt; ++l) {
                        uint32_t rep = 0u;
                        uint8_t ltype = 0u;
                        if (!r.read_uleb32(rep) || !r.read_u8(ltype)) return QUENTRA_ERR_INTERNAL;
                        impl->funcs[i].extra_locals += rep;
                    }
                    if (!decode_function_code(r, body_end, impl->funcs[i]) || r.pos() != body_end) {
                        return QUENTRA_ERR_INTERNAL;
                    }
                }
            }
            r.set_pos(sec_end);
        }

        if (!impl->has_mem || impl->memory.size() < WASM_MIN_MEM_BYTES ||
            impl->fn_seal_idx >= impl->funcs.size() ||
            impl->fn_open_idx >= impl->funcs.size() ||
            impl->fn_wipe_idx >= impl->funcs.size()) {
            return QUENTRA_ERR_STATE_INVALID;
        }

        impl->initialized = true;
        impl_ = std::move(impl);
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

bool WasmSandbox::ready() const noexcept {
    return impl_ != nullptr && impl_->initialized;
}

size_t WasmSandbox::linear_memory_bytes() const noexcept {
    if (!ready()) {
        return 0u;
    }
    return impl_->memory.size();
}

size_t WasmSandbox::import_count() const noexcept {
    if (impl_ == nullptr) {
        return 0u;
    }
    return impl_->imports_detected;
}

void WasmSandbox::wipe_memory() noexcept {
    if (!ready()) {
        return;
    }
    try {
        std::vector<WasmVal> args;
        std::vector<WasmVal> res;
        size_t steps = WASM_MAX_STEPS;
        (void)impl_->execute_func(impl_->fn_wipe_idx, args, res, 0u, steps);
        if (!impl_->memory.empty()) {
            quentra_secure_zero(impl_->memory.data(), impl_->memory.size());
        }
    } catch (...) {
    }
}

void WasmSandbox::destroy() noexcept {
    if (impl_ != nullptr) {
        wipe_memory();
        impl_.reset();
    }
}

quentra_status_t WasmSandbox::seal_isolated(
    const uint8_t key_64b[QUENTRA_WIDE_KEY_LEN],
    uint64_t domain_tag,
    const uint8_t *plaintext,
    size_t plaintext_len,
    std::vector<uint8_t> &out_ciphertext,
    uint8_t out_tag_32b[QUENTRA_TAG_LEN]
) noexcept {
    if (!ready() || key_64b == nullptr || out_tag_32b == nullptr) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (plaintext_len > 0u && plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > WASM_MAX_PAYLOAD) {
        return QUENTRA_ERR_OVERFLOW;
    }

    try {
        std::lock_guard<std::mutex> lock(impl_->mtx);
        WasmWipeGuard wipe_guard{this};

        if (impl_->memory.size() < WASM_MIN_MEM_BYTES) {
            return QUENTRA_ERR_STATE_INVALID;
        }
        uint8_t *mem_ptr = impl_->memory.data();

        std::memcpy(mem_ptr + WASM_KEY_OFFSET, key_64b, QUENTRA_WIDE_KEY_LEN);
        if (plaintext_len > 0u) {
            std::memcpy(mem_ptr + WASM_IN_OFFSET, plaintext, plaintext_len);
        }

        std::vector<WasmVal> args;
        args.push_back(WasmVal::from_i32(static_cast<int32_t>(plaintext_len)));
        args.push_back(WasmVal::from_u64(domain_tag));
        std::vector<WasmVal> results;
        size_t steps = WASM_MAX_STEPS;

        if (!impl_->execute_func(impl_->fn_seal_idx, args, results, 0u, steps) || results.size() != 1u) {
            return QUENTRA_ERR_INTERNAL;
        }
        const int32_t ret = results[0].s32;
        if (ret < 0 || static_cast<size_t>(ret) != plaintext_len) {
            return QUENTRA_ERR_INTERNAL;
        }

        out_ciphertext.resize(plaintext_len);
        if (plaintext_len > 0u) {
            std::memcpy(out_ciphertext.data(), mem_ptr + WASM_OUT_OFFSET, plaintext_len);
        }
        std::memcpy(out_tag_32b, mem_ptr + WASM_TAG_OFFSET, QUENTRA_TAG_LEN);
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t WasmSandbox::open_isolated(
    const uint8_t key_64b[QUENTRA_WIDE_KEY_LEN],
    uint64_t domain_tag,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t expected_tag_32b[QUENTRA_TAG_LEN],
    std::vector<uint8_t> &out_plaintext
) noexcept {
    if (!ready() || key_64b == nullptr || expected_tag_32b == nullptr) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (ciphertext_len > 0u && ciphertext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (ciphertext_len > WASM_MAX_PAYLOAD) {
        return QUENTRA_ERR_OVERFLOW;
    }

    try {
        std::lock_guard<std::mutex> lock(impl_->mtx);
        WasmWipeGuard wipe_guard{this};

        if (impl_->memory.size() < WASM_MIN_MEM_BYTES) {
            return QUENTRA_ERR_STATE_INVALID;
        }
        uint8_t *mem_ptr = impl_->memory.data();

        std::memcpy(mem_ptr + WASM_KEY_OFFSET, key_64b, QUENTRA_WIDE_KEY_LEN);
        std::memcpy(mem_ptr + WASM_TAG_OFFSET, expected_tag_32b, QUENTRA_TAG_LEN);
        if (ciphertext_len > 0u) {
            std::memcpy(mem_ptr + WASM_IN_OFFSET, ciphertext, ciphertext_len);
        }

        std::vector<WasmVal> args;
        args.push_back(WasmVal::from_i32(static_cast<int32_t>(ciphertext_len)));
        args.push_back(WasmVal::from_u64(domain_tag));
        std::vector<WasmVal> results;
        size_t steps = WASM_MAX_STEPS;

        if (!impl_->execute_func(impl_->fn_open_idx, args, results, 0u, steps) || results.size() != 1u) {
            return QUENTRA_ERR_INTERNAL;
        }
        const int32_t ret = results[0].s32;
        if (ret == -9) {
            return QUENTRA_ERR_AUTH_FAILED;
        }
        if (ret < 0 || static_cast<size_t>(ret) != ciphertext_len) {
            return QUENTRA_ERR_INTERNAL;
        }

        out_plaintext.resize(ciphertext_len);
        if (ciphertext_len > 0u) {
            std::memcpy(out_plaintext.data(), mem_ptr + WASM_OUT_OFFSET, ciphertext_len);
        }
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

}
