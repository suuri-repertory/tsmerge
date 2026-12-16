/**
 * @file ts_json.cpp
 * @brief 外部インデックスJSONおよびスリムマージ計画JSONの読み書き実装
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_json.hpp"
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <iostream>

namespace tsmerge {

namespace {

/**
 * @brief JSON文字列として安全に出力できるよう特殊文字をエスケープする
 * @param[in] s エスケープ対象のUTF-8文字列
 * @return std::string JSONエスケープ済み文字列
 */
std::string escape_json(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b";  break;
            case '\f': oss << "\\f";  break;
            case '\n': oss << "\\n";  break;
            case '\r': oss << "\\r";  break;
            case '\t': oss << "\\t";  break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4)
                        << std::setfill('0') << static_cast<int>(c);
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    return oss.str();
}

/**
 * @brief filesystem::path をJSON出力用のUTF-8文字列へ変換する
 * @param[in] p 変換対象のファイルパス
 * @return std::string UTF-8パス文字列
 */
std::string path_to_utf8(const std::filesystem::path& p) {
    auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

/**
 * @brief UTF-8文字列を filesystem::path へ変換する
 * @param[in] s UTF-8パス文字列
 * @return std::filesystem::path 変換されたパスオブジェクト
 */
std::filesystem::path utf8_to_path(const std::string& s) {
#ifdef _WIN32
    std::u8string u8(reinterpret_cast<const char8_t*>(s.data()), s.size());
    return std::filesystem::path(u8);
#else
    return std::filesystem::path(s);
#endif
}

/**
 * @brief バイト配列を小文字16進文字列へエンコードする
 * @param[in] data 入力バイト列の先頭ポインタ
 * @param[in] len  入力バイト数
 * @return std::string 16進文字列
 */
std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = *(data + i);
        out.at(i * 2)     = HEX[(b >> 4) & 0x0F];
        out.at(i * 2 + 1) = HEX[b & 0x0F];
    }
    return out;
}

/**
 * @brief 16進文字列を188バイトTSパケットへデコードする
 * @param[in]  hex     376文字の16進文字列
 * @param[out] out_pkt デコードされた188バイトパケット
 * @return true  デコード成功
 * @return false 長さ不正または非16進文字を含む場合
 */
bool hex_to_bytes(const std::string& hex, TsPacket& out_pkt) {
    if (hex.size() != TS_PACKET_SIZE * 2) return false;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < TS_PACKET_SIZE; ++i) {
        int hi = val(hex.at(i * 2));
        int lo = val(hex.at(i * 2 + 1));
        if (hi < 0 || lo < 0) return false;
        out_pkt.at(i) = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

/**
 * @brief 実行バイナリの監査情報をJSONオブジェクト形式でストリームへ書き出す
 * @param[in,out] out    出力ストリーム
 * @param[in]     exe    実行バイナリ情報
 * @param[in]     indent インデント用空白文字列
 */
void write_exe_info_json(
    std::ostream& out,
    const ExecutableInfo& exe,
    const std::string& indent)
{
    std::string in2 = indent + "  ";
    out << "{\n"
        << in2 << "\"path\": \"" << escape_json(path_to_utf8(exe.exe_path)) << "\",\n"
        << in2 << "\"last_write_time\": \"" << escape_json(exe.last_write_time_iso) << "\",\n"
        << in2 << "\"last_write_epoch_sec\": " << exe.last_write_epoch_sec << ",\n"
        << in2 << "\"build_timestamp\": \"" << escape_json(exe.build_timestamp) << "\"\n"
        << indent << "}";
}

/**
 * @brief FilePsiIndex の内容をJSON形式でストリームへ書き出す
 * @param[in,out] out    出力ストリーム
 * @param[in]     psi    書き出すPSIインデックス構造体
 * @param[in]     indent インデント用空白文字列
 */
void write_psi_index_body(
    std::ostream& out,
    const FilePsiIndex& psi,
    const std::string& indent)
{
    std::string pad2 = indent + "  ";
    std::string pad3 = indent + "    ";
    out << pad2 << "\"filepath\": \"" << escape_json(path_to_utf8(psi.filepath)) << "\",\n"
        << pad2 << "\"total_packets\": " << psi.total_packets << ",\n"
        << pad2 << "\"source_mtime_epoch_ns\": " << psi.source_mtime.time_since_epoch().count() << ",\n"
        << pad2 << "\"has_pmt\": " << (psi.has_pmt ? "true" : "false") << ",\n"
        << pad2 << "\"pmt_pid\": " << psi.pmt_pid << ",\n"
        << pad2 << "\"pcr_pid\": " << psi.pcr_pid << ",\n"
        << pad2 << "\"service_id\": " << psi.service_id << ",\n";

    if (psi.first_pcr.has_value()) {
        out << pad2 << "\"first_pcr\": " << *psi.first_pcr << ",\n";
    } else {
        out << pad2 << "\"first_pcr\": null,\n";
    }

    out << pad2 << "\"content_fingerprint\": " << psi.content_fingerprint << ",\n"
        << pad2 << "\"validity\": {\n"
        << pad3 << "\"valid\": " << (psi.validity.valid ? "true" : "false") << ",\n"
        << pad3 << "\"pat_count\": " << psi.validity.pat_count << ",\n"
        << pad3 << "\"pmt_count\": " << psi.validity.pmt_count << ",\n"
        << pad3 << "\"crc_errors\": " << psi.validity.crc_errors << ",\n"
        << pad3 << "\"cc_discontinuities\": " << psi.validity.cc_discontinuities << ",\n"
        << pad3 << "\"message\": \"" << escape_json(psi.validity.message) << "\"\n"
        << pad2 << "},\n";

    out << pad2 << "\"pat_blocks\": [\n";
    for (size_t i = 0; i < psi.pat_blocks.size(); ++i) {
        const auto& b = psi.pat_blocks.at(i);
        out << pad3 << "{\"version\": " << static_cast<int>(b.version_number)
            << ", \"start_packet\": " << b.start_packet
            << ", \"end_packet\": " << b.end_packet
            << ", \"template_hex_list\": [";
        for (size_t j = 0; j < b.template_packets.size(); ++j) {
            std::string hex = bytes_to_hex(b.template_packets.at(j).data(), TS_PACKET_SIZE);
            out << "\"" << hex << "\"";
            if (j + 1 < b.template_packets.size()) out << ", ";
        }
        out << "]}";
        if (i + 1 < psi.pat_blocks.size()) out << ",";
        out << "\n";
    }
    out << pad2 << "],\n";

    out << pad2 << "\"pmt_blocks\": [\n";
    for (size_t i = 0; i < psi.pmt_blocks.size(); ++i) {
        const auto& b = psi.pmt_blocks.at(i);
        out << pad3 << "{\"version\": " << static_cast<int>(b.version_number)
            << ", \"start_packet\": " << b.start_packet
            << ", \"end_packet\": " << b.end_packet
            << ", \"template_hex_list\": [";
        for (size_t j = 0; j < b.template_packets.size(); ++j) {
            std::string hex = bytes_to_hex(b.template_packets.at(j).data(), TS_PACKET_SIZE);
            out << "\"" << hex << "\"";
            if (j + 1 < b.template_packets.size()) out << ", ";
        }
        out << "]}";
        if (i + 1 < psi.pmt_blocks.size()) out << ",";
        out << "\n";
    }
    out << pad2 << "],\n";

    out << pad2 << "\"pat_occurrences\": [\n";
    for (size_t i = 0; i < psi.pat_occurrences.size(); ++i) {
        const auto& o = psi.pat_occurrences.at(i);
        out << pad3 << "[" << o.packet_index << ", "
            << static_cast<int>(o.continuity_counter) << ", "
            << static_cast<int>(o.version_number) << ", "
            << static_cast<int>(o.sub_index) << "]";
        if (i + 1 < psi.pat_occurrences.size()) out << ",";
        out << "\n";
    }
    out << pad2 << "],\n";

    out << pad2 << "\"pmt_occurrences\": [\n";
    for (size_t i = 0; i < psi.pmt_occurrences.size(); ++i) {
        const auto& o = psi.pmt_occurrences.at(i);
        out << pad3 << "[" << o.packet_index << ", "
            << static_cast<int>(o.continuity_counter) << ", "
            << static_cast<int>(o.version_number) << ", "
            << static_cast<int>(o.sub_index) << "]";
        if (i + 1 < psi.pmt_occurrences.size()) out << ",";
        out << "\n";
    }
    out << pad2 << "],\n";

    out << pad2 << "\"pcr_anchors\": [\n";
    for (size_t i = 0; i < psi.pcr_anchors.size(); ++i) {
        const auto& a = psi.pcr_anchors.at(i);
        out << pad3 << "[" << a.first << ", " << a.second << "]";
        if (i + 1 < psi.pcr_anchors.size()) out << ",";
            out << "\n";
        }
    out << pad2 << "]\n";
}

/**
 * @brief 外部ライブラリ非依存で本ツール出力JSONを高速パースする軽量再帰下降JSONパーサ
 */
class MiniJsonParser {
public:
    /**
     * @brief コンストラクタ
     * @param[in] src パース対象のJSON文字列全体
     */
    explicit MiniJsonParser(const std::string& src) : s_(src), pos_(0) {}

    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_.at(pos_) == ' ' || s_.at(pos_) == '\t' ||
                s_.at(pos_) == '\n' || s_.at(pos_) == '\r'))
        {
            ++pos_;
        }
    }

    bool consume(char ch) {
        skip_ws();
        if (pos_ < s_.size() && s_.at(pos_) == ch) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool parse_string(std::string& out) {
        skip_ws();
        if (pos_ >= s_.size() || s_.at(pos_) != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_.at(pos_++);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char esc = s_.at(pos_++);
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u':
                        if (pos_ + 4 > s_.size()) return false;
                        pos_ += 4;
                        out.push_back('?');
                        break;
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_uint(uint64_t& out) {
        skip_ws();
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_.at(pos_)))) {
            return false;
        }
        uint64_t v = 0;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_.at(pos_)))) {
            v = v * 10ULL + static_cast<uint64_t>(s_.at(pos_++) - '0');
        }
        out = v;
        return true;
    }

    bool parse_int64(int64_t& out) {
        skip_ws();
        bool neg = false;
        if (pos_ < s_.size() && s_.at(pos_) == '-') {
            neg = true;
            ++pos_;
        }
        uint64_t uv = 0;
        if (!parse_uint(uv)) return false;
        out = neg ? -static_cast<int64_t>(uv) : static_cast<int64_t>(uv);
        return true;
    }

    bool parse_bool(bool& out) {
        skip_ws();
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = false;
            return true;
        }
        return false;
    }

    bool parse_null() {
        skip_ws();
        if (s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return true;
        }
        return false;
    }

    bool skip_value() {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        char c = s_.at(pos_);
        if (c == '"') {
            std::string dummy;
            return parse_string(dummy);
        } else if (c == '{') {
            ++pos_;
            while (pos_ < s_.size()) {
                skip_ws();
                if (consume('}')) return true;
                std::string k;
                if (!parse_string(k)) return false;
                if (!consume(':')) return false;
                if (!skip_value()) return false;
                skip_ws();
                if (consume(',')) continue;
                if (consume('}')) return true;
                return false;
            }
            return false;
        } else if (c == '[') {
            ++pos_;
            while (pos_ < s_.size()) {
                skip_ws();
                if (consume(']')) return true;
                if (!skip_value()) return false;
                skip_ws();
                if (consume(',')) continue;
                if (consume(']')) return true;
                return false;
            }
            return false;
        } else if (c == 't' || c == 'f') {
            bool b = false;
            return parse_bool(b);
        } else if (c == 'n') {
            return parse_null();
        } else {
            int64_t v = 0;
            return parse_int64(v);
        }
    }

    bool parse_blocks(std::vector<PsiBlock>& blocks) {
        skip_ws();
        if (!consume('[')) return false;
        while (pos_ < s_.size()) {
            skip_ws();
            if (consume(']')) return true;
            if (!consume('{')) return false;
            PsiBlock b;
            while (pos_ < s_.size()) {
                skip_ws();
                if (consume('}')) break;
                std::string k;
                if (!parse_string(k)) return false;
                if (!consume(':')) return false;
                if (k == "version") {
                    uint64_t v = 0;
                    if (!parse_uint(v)) return false;
                    b.version_number = static_cast<uint8_t>(v);
                } else if (k == "start_packet") {
                    if (!parse_uint(b.start_packet)) return false;
                } else if (k == "end_packet") {
                    if (!parse_uint(b.end_packet)) return false;
                } else if (k == "template_hex_list") {
                    if (!consume('[')) return false;
                    while (pos_ < s_.size()) {
                        skip_ws();
                        if (consume(']')) break;
                        std::string hex;
                        if (!parse_string(hex)) return false;
                        TsPacket pkt{};
                        if (!hex_to_bytes(hex, pkt)) return false;
                        b.template_packets.push_back(pkt);
                        skip_ws();
                        if (consume(',')) continue;
                        if (consume(']')) break;
                        return false;
                    }
                } else {
                    if (!skip_value()) return false;
                }
                skip_ws();
                if (consume(',')) continue;
                if (consume('}')) break;
                return false;
            }
            blocks.push_back(std::move(b));
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return false;
        }
        return false;
    }

    bool parse_occurrences(std::vector<PsiPacketOccurrence>& occs) {
        skip_ws();
        if (!consume('[')) return false;
        while (pos_ < s_.size()) {
            skip_ws();
            if (consume(']')) return true;
            if (!consume('[')) return false;
            uint64_t pkt_idx = 0, cc = 0, ver = 0, sub = 0;
            if (!parse_uint(pkt_idx)) return false;
            if (!consume(',')) return false;
            if (!parse_uint(cc)) return false;
            if (!consume(',')) return false;
            if (!parse_uint(ver)) return false;
            if (!consume(',')) return false;
            if (!parse_uint(sub)) return false;
            if (!consume(']')) return false;

            occs.push_back(PsiPacketOccurrence{
                pkt_idx, static_cast<uint8_t>(ver),
                static_cast<uint8_t>(cc), static_cast<uint8_t>(sub)
            });

            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return false;
        }
        return false;
    }

    /**
     * @brief インデックスJSON内の pcr_anchors 配列 ([packet_index, pcr_value]) をパースする
     * @param[out] anchors パース結果のPCRアンカーリスト
     * @return true  パース成功
     * @return false JSON構文エラー
     */
    bool parse_pcr_anchors(std::vector<std::pair<PacketIndex, uint64_t>>& anchors) {
        skip_ws();
        if (!consume('[')) return false;
        while (pos_ < s_.size()) {
            skip_ws();
            if (consume(']')) return true;
            if (!consume('[')) return false;
            uint64_t pkt_idx = 0, pcr_val = 0;
            if (!parse_uint(pkt_idx)) return false;
            if (!consume(',')) return false;
            if (!parse_uint(pcr_val)) return false;
            if (!consume(']')) return false;
            anchors.emplace_back(pkt_idx, pcr_val);
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return false;
        }
        return false;
    }

    /**
     * @brief インデックスJSON内の index オブジェクト各フィールドをパースする
     * @param[out] psi パース結果を格納する FilePsiIndex 構造体
     * @return true  パース成功
     * @return false JSON構文エラー
     */
    bool parse_psi_index_fields(FilePsiIndex& psi) {
        if (!consume('{')) return false;
        while (pos_ < s_.size()) {
            skip_ws();
            if (consume('}')) return true;
            std::string k;
            if (!parse_string(k)) return false;
            if (!consume(':')) return false;
            if (k == "filepath") {
                std::string p;
                if (!parse_string(p)) return false;
                psi.filepath = utf8_to_path(p);
            } else if (k == "total_packets") {
                if (!parse_uint(psi.total_packets)) return false;
            } else if (k == "source_mtime_epoch_ns") {
                int64_t mtime_ns = 0;
                if (!parse_int64(mtime_ns)) return false;
                if (mtime_ns != 0) {
                    psi.source_mtime = std::filesystem::file_time_type(
                        std::filesystem::file_time_type::duration(mtime_ns));
                }
            } else if (k == "has_pmt") {
                if (!parse_bool(psi.has_pmt)) return false;
            } else if (k == "pmt_pid") {
                uint64_t v = 0;
                if (!parse_uint(v)) return false;
                psi.pmt_pid = static_cast<uint16_t>(v);
            } else if (k == "service_id") {
                uint64_t v = 0;
                if (!parse_uint(v)) return false;
                psi.service_id = static_cast<uint16_t>(v);
            } else if (k == "first_pcr") {
                if (!parse_null()) {
                    uint64_t v = 0;
                    if (!parse_uint(v)) return false;
                    psi.first_pcr = v;
                }
            } else if (k == "content_fingerprint") {
                if (!parse_uint(psi.content_fingerprint)) return false;
            } else if (k == "pat_blocks") {
                if (!parse_blocks(psi.pat_blocks)) return false;
            } else if (k == "pmt_blocks") {
                if (!parse_blocks(psi.pmt_blocks)) return false;
            } else if (k == "pat_occurrences") {
                if (!parse_occurrences(psi.pat_occurrences)) return false;
            } else if (k == "pmt_occurrences") {
                if (!parse_occurrences(psi.pmt_occurrences)) return false;
            } else if (k == "pcr_pid") {
                uint64_t v = 0;
                if (!parse_uint(v)) return false;
                psi.pcr_pid = static_cast<uint16_t>(v);
            } else if (k == "pcr_anchors") {
                if (!parse_pcr_anchors(psi.pcr_anchors)) return false;
            } else {
                if (!skip_value()) return false;
            }
            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) return true;
            return false;
        }
        return false;
    }
    
    /**
     * @brief マージ計画JSON内の segments 配列をパースする
     * @param[out] segments パース結果のセグメント配列
     * @return true  パース成功
     * @return false JSON構文エラー
     */
    bool parse_segments_array(std::vector<MergeSegment>& segments) {
        if (!consume('[')) return false;
        while (pos_ < s_.size()) {
            skip_ws();
            if (consume(']')) return true;
            if (!consume('{')) return false;
            MergeSegment seg;
            while (pos_ < s_.size()) {
                skip_ws();
                if (consume('}')) break;
                std::string sk;
                if (!parse_string(sk)) return false;
                if (!consume(':')) return false;
                if (sk == "source") {
                    std::string sv;
                    if (!parse_string(sv)) return false;
                    if (sv == "file1") seg.source = MergeSource::File1Only;
                    else if (sv == "file2") seg.source = MergeSource::File2Only;
                    else seg.source = MergeSource::BothMatched;
                } else if (sk == "out_start") {
                    if (!parse_uint(seg.out_start)) return false;
                } else if (sk == "in1_start") {
                    if (!parse_uint(seg.in1_start)) return false;
                } else if (sk == "in2_start") {
                    if (!parse_uint(seg.in2_start)) return false;
                } else if (sk == "length") {
                    if (!parse_uint(seg.length)) return false;
                } else if (sk == "is_forced") {
                    if (!parse_bool(seg.is_forced)) return false;
                } else if (sk == "reason") {
                    if (!parse_string(seg.reason)) return false;
                } else {
                    if (!skip_value()) return false;
                }
                skip_ws();
                if (consume(',')) continue;
                if (consume('}')) break;
                return false;
            }
            segments.push_back(seg);
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return false;
        }
        return false;
    }
    
private:
const std::string& s_;
size_t pos_ = 0;
};

} // namespace

bool save_prescan_index_json(
    const std::filesystem::path& json_path,
    const ExecutableInfo& exe_info,
    const FilePsiIndex& psi)
{
    std::ofstream out(json_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;

    out << "{\n"
        << "  \"format_type\": \"tsmerge_psi_index\",\n"
        << "  \"format_version\": \"" << INDEX_JSON_FORMAT_VERSION << "\",\n"
        << "  \"app_name\": \"" << APP_NAME << "\",\n"
        << "  \"app_version\": \"" << APP_VERSION << "\",\n"
        << "  \"generator_exe\": ";
    write_exe_info_json(out, exe_info, "  ");
    out << ",\n"
        << "  \"index\": {\n";
    write_psi_index_body(out, psi, "  ");
    out << "  }\n"
        << "}\n";
    return static_cast<bool>(out);
}

bool load_prescan_index_json(
    const std::filesystem::path& json_path,
    FilePsiIndex& out_psi)
{
    std::ifstream ifs(json_path, std::ios::binary);
    std::error_code ec;
    if (!std::filesystem::exists(json_path, ec)) {
        std::cerr << "Error: JSON file not found: " << path_str(json_path) << "\n";
        return false;
    }
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();

    out_psi = FilePsiIndex{};
    MiniJsonParser parser(content);
    if (!parser.consume('{')) return false;
    while (true) {
        parser.skip_ws();
        if (parser.consume('}')) return true;
        std::string k;
        if (!parser.parse_string(k)) return false;
        if (!parser.consume(':')) return false;
        if (k == "index") {
            if (!parser.parse_psi_index_fields(out_psi)) return false;
        } else if (k == "format_version") {
            std::string ver;
            if (!parser.parse_string(ver)) return false;
            if (ver != INDEX_JSON_FORMAT_VERSION) {
                std::cerr << "Warning: Index JSON format_version mismatch (file=\"" << ver
                          << "\", supported=\"" << INDEX_JSON_FORMAT_VERSION
                          << "\"). Newer format features may be ignored.\n";
            }
        } else {
            if (!parser.skip_value()) return false;
        }
        parser.skip_ws();
        if (parser.consume(',')) continue;
        if (parser.consume('}')) return true;
        return false;
    }
}

bool save_merge_plan_json(
    const std::filesystem::path& json_path,
    const MergePlan& plan)
{
    std::ofstream out(json_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;

    out << "{\n"
        << "  \"format_type\": \"tsmerge_merge_plan\",\n"
        << "  \"format_version\": \"" << MERGE_JSON_FORMAT_VERSION << "\",\n"
        << "  \"app_name\": \"" << APP_NAME << "\",\n"
        << "  \"app_version\": \"" << APP_VERSION << "\",\n"
        << "  \"generator_exe\": ";
    write_exe_info_json(out, plan.generator_exe, "  ");
    out << ",\n"
        << "  \"file1_path\": \"" << escape_json(path_to_utf8(plan.file1_path)) << "\",\n"
        << "  \"file2_path\": \"" << escape_json(path_to_utf8(plan.file2_path)) << "\",\n"
        << "  \"index1_path\": \"" << escape_json(path_to_utf8(plan.index1_json_path)) << "\",\n"
        << "  \"index2_path\": \"" << escape_json(path_to_utf8(plan.index2_json_path)) << "\",\n"
        << "  \"merged_path\": \"" << escape_json(path_to_utf8(plan.merged_path)) << "\",\n"
        << "  \"target_service_id\": " << plan.target_service_id << ",\n"
        << "  \"used_forced_merge\": " << (plan.used_forced_merge ? "true" : "false") << ",\n"
        << "  \"dropped_unaligned_tail\": " << (plan.dropped_unaligned_tail ? "true" : "false") << ",\n"
        << "  \"priority_winner\": \"" << escape_json(plan.priority_winner) << "\",\n"
        << "  \"priority_reason\": \"" << escape_json(plan.priority_reason) << "\",\n"
        << "  \"merged_total_packets\": " << plan.merged_total_packets << ",\n"
        << "  \"last_packet_source_file\": " << plan.last_packet_source_file << ",\n";

    out << "  \"forced_records\": [\n";
    for (size_t i = 0; i < plan.forced_records.size(); ++i) {
        const auto& rec = plan.forced_records.at(i);
        out << "    {\"segment_index\": " << rec.segment_index
            << ", \"out_start\": " << rec.out_start
            << ", \"length\": " << rec.length
            << ", \"chosen_order\": \"" << escape_json(rec.chosen_order) << "\""
            << ", \"decision_rule\": \"" << escape_json(rec.decision_rule) << "\""
            << ", \"detail\": \"" << escape_json(rec.detail) << "\"}";
        if (i + 1 < plan.forced_records.size()) out << ",";
        out << "\n";
    }
    out << "  ],\n";

    out << "  \"segments\": [\n";
    for (size_t i = 0; i < plan.segments.size(); ++i) {
        const auto& seg = plan.segments.at(i);
        const char* src_str = "both";
        if (seg.source == MergeSource::File1Only) src_str = "file1";
        else if (seg.source == MergeSource::File2Only) src_str = "file2";

        out << "    {\"index\": " << i
            << ", \"source\": \"" << src_str << "\""
            << ", \"out_start\": " << seg.out_start
            << ", \"in1_start\": " << seg.in1_start
            << ", \"in2_start\": " << seg.in2_start
            << ", \"length\": " << seg.length
            << ", \"is_forced\": " << (seg.is_forced ? "true" : "false")
            << ", \"reason\": \"" << escape_json(seg.reason) << "\"}";
        if (i + 1 < plan.segments.size()) out << ",";
        out << "\n";
    }
    out << "  ]\n"
        << "}\n";
    return static_cast<bool>(out);
}

bool load_merge_plan_json(
    const std::filesystem::path& json_path,
    MergePlan& out_plan)
{
    std::ifstream ifs(json_path, std::ios::binary);
    std::error_code ec;
    if (!std::filesystem::exists(json_path, ec)) {
        std::cerr << "Error: JSON file not found: " << path_str(json_path) << "\n";
        return false;
    }
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();

    out_plan = MergePlan{};
    out_plan.json_info_path = json_path;
    MiniJsonParser parser(content);
    if (!parser.consume('{')) return false;

    while (true) {
        parser.skip_ws();
        if (parser.consume('}')) return true;
        std::string k;
        if (!parser.parse_string(k)) return false;
        if (!parser.consume(':')) return false;

        if (k == "file1_path") {
            std::string s;
            if (!parser.parse_string(s)) return false;
            out_plan.file1_path = utf8_to_path(s);
        } else if (k == "file2_path") {
            std::string s;
            if (!parser.parse_string(s)) return false;
            out_plan.file2_path = utf8_to_path(s);
        } else if (k == "index1_path") {
            std::string s;
            if (!parser.parse_string(s)) return false;
            out_plan.index1_json_path = utf8_to_path(s);
        } else if (k == "index2_path") {
            std::string s;
            if (!parser.parse_string(s)) return false;
            out_plan.index2_json_path = utf8_to_path(s);
        } else if (k == "merged_path") {
            std::string s;
            if (!parser.parse_string(s)) return false;
            out_plan.merged_path = utf8_to_path(s);
        } else if (k == "target_service_id") {
            uint64_t v = 0;
            if (!parser.parse_uint(v)) return false;
            out_plan.target_service_id = static_cast<uint16_t>(v);
        } else if (k == "used_forced_merge") {
            if (!parser.parse_bool(out_plan.used_forced_merge)) return false;
        } else if (k == "dropped_unaligned_tail") {
            if (!parser.parse_bool(out_plan.dropped_unaligned_tail)) return false;
        } else if (k == "priority_winner") {
            if (!parser.parse_string(out_plan.priority_winner)) return false;
        } else if (k == "priority_reason") {
            if (!parser.parse_string(out_plan.priority_reason)) return false;
        } else if (k == "merged_total_packets") {
            if (!parser.parse_uint(out_plan.merged_total_packets)) return false;
        } else if (k == "last_packet_source_file") {
            int64_t v = 1;
            if (!parser.parse_int64(v)) return false;
            out_plan.last_packet_source_file = static_cast<int>(v);
        } else if (k == "segments") {
            if (!parser.parse_segments_array(out_plan.segments)) return false;
        } else if (k == "format_version") {
            std::string ver;
            if (!parser.parse_string(ver)) return false;
            if (ver != MERGE_JSON_FORMAT_VERSION) {
                std::cerr << "Warning: Merge plan JSON format_version mismatch (file=\"" << ver
                          << "\", supported=\"" << MERGE_JSON_FORMAT_VERSION
                          << "\"). Newer format features may be ignored.\n";
            }
        } else {
            if (!parser.skip_value()) return false;
        }
        parser.skip_ws();
        if (parser.consume(',')) continue;
        if (parser.consume('}')) return true;
        return false;
    }
}

} // namespace tsmerge

