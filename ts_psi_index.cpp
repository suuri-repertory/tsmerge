/**
 * @file ts_psi_index.cpp
 * @brief 単一パスPSIインデックス構築、マルチパケットPSIセクション再構成、CRC32および連続性検証の実装
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_psi_index.hpp"
#include "ts_fast_io.hpp"
#include <algorithm>
#include <cstring>
#include <map>

namespace tsmerge {

namespace {

/**
 * @brief MPEG-2 CRC32 (多項式 0x04C11DB7) の256要素ルックアップテーブルをコンパイル時生成する
 * @return constexpr std::array<uint32_t, 256> 生成されたCRC32テーブル
 */
constexpr std::array<uint32_t, 256> make_crc32_table() {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i << 24;
        for (int j = 0; j < 8; ++j) {
            if (crc & 0x80000000U) {
                crc = (crc << 1) ^ 0x04C11DB7U;
            } else {
                crc <<= 1;
            }
        }
        table.at(i) = crc;
    }
    return table;
}

constexpr auto MPEG2_CRC32_TABLE = make_crc32_table();

/**
 * @brief 1〜N個の連続パケットから再構成された単一PSIセクション情報
 */
struct AssembledSection {
    uint8_t table_id = 0;                    ///< テーブルID (PAT=0x00, PMT=0x02)
    uint8_t version_number = 0;              ///< セクションの version_number (0..31)
    std::vector<uint8_t> section_bytes;      ///< 再構成されたセクション生バイト列（CRC含む）
    std::vector<PacketIndex> packet_indices; ///< 構成パケットの各パケット番号
    std::vector<uint8_t> packet_ccs;         ///< 構成パケットの各 Continuity Counter
    std::vector<TsPacket> packets;           ///< 構成パケットの188バイト生データ群
    bool crc_ok = false;                     ///< CRC32検証に合格したか
};

/**
 * @brief 複数パケットにまたがる長大なPSIセクション（PAT/PMT）をペイロード連結して復元するクラス
 */
class PsiSectionAssembler {
public:
    /**
     * @brief 同一PIDのTSパケットを1つ投入し、セクション全体が完成した場合は結果を返す
     * @param[in] pkt_idx ファイル先頭からのパケット番号
     * @param[in] pkt     投入する188バイトTSパケット
     * @return std::optional<AssembledSection> セクション完成時は再構成結果、未完または破棄時は std::nullopt
     */
    std::optional<AssembledSection> feed(PacketIndex pkt_idx, const TsPacket& pkt) {
        const auto h = PacketHeader::parse(pkt);
        if (!h.has_payload()) return std::nullopt;

        size_t off = 4;
        if (h.has_adaptation()) {
            off += 1 + static_cast<size_t>(pkt.at(4));
        }
        if (off >= TS_PACKET_SIZE) return std::nullopt;

         // PUSI=1 のパケットは pointer_field 分をスキップした位置から
         // 新規PSIセクション（section_length+3バイト）の収集を開始する
         if (h.payload_unit_start) {
            uint8_t pointer = pkt.at(off);
            off += 1 + static_cast<size_t>(pointer);
            if (off + 3 > TS_PACKET_SIZE) {
                reset();
                return std::nullopt;
            }
            reset();
            active_ = true;
            expected_cc_ = static_cast<uint8_t>((h.continuity_counter + 1) & 0x0F);
            uint16_t sec_len = static_cast<uint16_t>(
                ((pkt.at(off + 1) & 0x0F) << 8) | pkt.at(off + 2));
            total_needed_ = static_cast<size_t>(sec_len) + 3;

            size_t avail = TS_PACKET_SIZE - off;
            size_t take = std::min(avail, total_needed_);
            buf_.insert(buf_.end(), pkt.begin() + off, pkt.begin() + off + take);
            indices_.push_back(pkt_idx);
            ccs_.push_back(h.continuity_counter);
            pkts_.push_back(pkt);
        } else {
            if (!active_) return std::nullopt;
            if (h.continuity_counter != expected_cc_) {
                reset();
                return std::nullopt;
            }
            expected_cc_ = static_cast<uint8_t>((h.continuity_counter + 1) & 0x0F);
            size_t remain = (total_needed_ > buf_.size()) ? (total_needed_ - buf_.size()) : 0;
            size_t avail = TS_PACKET_SIZE - off;
            size_t take = std::min(avail, remain);
            buf_.insert(buf_.end(), pkt.begin() + off, pkt.begin() + off + take);
            indices_.push_back(pkt_idx);
            ccs_.push_back(h.continuity_counter);
            pkts_.push_back(pkt);
        }

        if (active_ && buf_.size() >= total_needed_ && total_needed_ >= 8) {
            AssembledSection sec;
            sec.table_id = buf_.at(0);
            sec.version_number = (buf_.at(5) >> 1) & 0x1F;
            sec.section_bytes = std::move(buf_);
            sec.packet_indices = std::move(indices_);
            sec.packet_ccs = std::move(ccs_);
            sec.packets = std::move(pkts_);
            sec.crc_ok = (calc_mpeg2_crc32(sec.section_bytes.data(), sec.section_bytes.size()) == 0);
            reset();
            return sec;
        }
        return std::nullopt;
    }

    /**
     * @brief 組み立て途中の内部バッファ状態をリセットする
     */
    void reset() {
        active_ = false;
        total_needed_ = 0;
        buf_.clear();
        indices_.clear();
        ccs_.clear();
        pkts_.clear();
    }

private:
    bool active_ = false;
    uint8_t expected_cc_ = 0;
    size_t total_needed_ = 0;
    std::vector<uint8_t> buf_;
    std::vector<PacketIndex> indices_;
    std::vector<uint8_t> ccs_;
    std::vector<TsPacket> pkts_;
};

/**
 * @brief PATに記載された候補PMT PIDごとの1パス追跡状態
 */
struct CandidatePmtTracker {
    uint16_t service_id = 0;                      ///< 対応するサービスID (program_number)
    PsiSectionAssembler assembler;                ///< マルチパケットPMTセクション再構成器
    std::vector<PsiPacketOccurrence> occurrences; ///< 観測されたPMTパケット出現履歴
    std::vector<PsiBlock> blocks;                 ///< バージョン区間ブロック履歴
    uint8_t cur_block_ver = 0xFF;                 ///< 直近ブロックの version_number
    uint64_t packet_count = 0;                    ///< 観測された総パケット数
    uint64_t crc_errors = 0;                      ///< CRC32エラー回数
    uint64_t cc_discontinuities = 0;              ///< Continuity Counter 不連続回数
    std::optional<uint8_t> last_cc;               ///< 直前パケットの Continuity Counter
};

/**
 * @brief 再構成済みの正常PSIセクションを出現リストおよびバージョンブロックリストへ追記する
 * @param[in]     sec           正常に再構成されたPSIセクション
 * @param[in,out] out_occs      追記先のパケット出現リスト
 * @param[in,out] out_blocks    追記先のバージョンブロックリスト
 * @param[in,out] cur_block_ver 直前ブロックのバージョン番号（変化時に新ブロックを開始）
 */
void record_section_to_blocks(
    const AssembledSection& sec,
    std::vector<PsiPacketOccurrence>& out_occs,
    std::vector<PsiBlock>& out_blocks,
    uint8_t& cur_block_ver)
{
    if (sec.packet_indices.empty()) return;
    PacketIndex first_pkt = sec.packet_indices.at(0);

    if (out_blocks.empty() || sec.version_number != cur_block_ver) {
        if (!out_blocks.empty()) {
            out_blocks.back().end_packet = first_pkt;
        }
        PsiBlock blk;
        blk.version_number = sec.version_number;
        blk.start_packet = out_blocks.empty() ? 0 : first_pkt;
        blk.template_packets = sec.packets;
        out_blocks.push_back(std::move(blk));
        cur_block_ver = sec.version_number;
    }

    for (size_t i = 0; i < sec.packet_indices.size(); ++i) {
        out_occs.push_back(PsiPacketOccurrence{
            sec.packet_indices.at(i),
            sec.version_number,
            sec.packet_ccs.at(i),
            static_cast<uint8_t>(i)
        });
    }
}

} // namespace

uint32_t calc_mpeg2_crc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        uint8_t idx = static_cast<uint8_t>((crc >> 24) ^ *(data + i));
        crc = (crc << 8) ^ MPEG2_CRC32_TABLE.at(idx);
    }
    return crc;
}

bool build_file_psi_index(
    const std::filesystem::path& filepath,
    std::optional<uint16_t> target_service_id,
    FilePsiIndex& out_index,
    int progress_step,
    const std::string& progress_label)
{
    out_index = FilePsiIndex{};
    out_index.filepath = filepath;
    FastTsReader reader;
    if (!reader.open(filepath)) {
        return false;
    }

    std::error_code mtime_ec;
    out_index.source_mtime = std::filesystem::last_write_time(filepath, mtime_ec);

    out_index.total_packets = reader.total_packets();
    ProgressReporter prog(progress_label, out_index.total_packets, progress_step);
    uint64_t fnv_hash = 14695981039346656037ULL;

    PsiSectionAssembler pat_asm;
    uint8_t cur_pat_ver = 0xFF;
    std::optional<uint8_t> last_pat_cc;
    std::map<uint16_t, CandidatePmtTracker> candidate_pmts;

    for (PacketIndex idx = 0; idx < out_index.total_packets; ++idx) {
        if ((idx & 0x3FFFULL) == 0) prog.update(idx);
        const TsPacket* pkt_ptr = reader.read_next_packet();
        if (!pkt_ptr) break;
        const TsPacket& pkt = *pkt_ptr;

        if ((idx & 0x3FFULL) == 0) {
            uint64_t sample = 0;
            std::memcpy(&sample, pkt.data(), sizeof(uint64_t));
            fnv_hash ^= sample;
            fnv_hash *= 1099511628211ULL;
        }

        const auto h = PacketHeader::parse(pkt);
        if (h.sync_byte != TS_SYNC_BYTE || h.transport_error) {
            continue;
        }

        auto pcr = extract_pcr(pkt);
        if (pcr.has_value()) {
            if (!out_index.first_pcr.has_value()) {
                out_index.first_pcr = pcr;
            }
            if (out_index.pcr_pid == 0xFFFF) {
                out_index.pcr_pid = h.pid;
            }
            if (h.pid == out_index.pcr_pid) {
                out_index.pcr_anchors.emplace_back(idx, *pcr);
            }
        }

        if (h.pid == PID_PAT) {
            ++out_index.validity.pat_count;
            if (last_pat_cc.has_value()) {
                uint8_t exp_cc = static_cast<uint8_t>((*last_pat_cc + 1) & 0x0F);
                if (h.continuity_counter != exp_cc) {
                    ++out_index.validity.cc_discontinuities;
                }
            }
            last_pat_cc = h.continuity_counter;

            auto sec_opt = pat_asm.feed(idx, pkt);
            if (sec_opt.has_value()) {
                const auto& sec = *sec_opt;
                if (sec.table_id == 0x00 && sec.crc_ok) {
                    record_section_to_blocks(
                        sec, out_index.pat_occurrences,
                        out_index.pat_blocks, cur_pat_ver);

                    // PATペイロード（8バイトヘッダ〜末尾4バイトCRC直前）から
                    // 4バイト単位の (service_id, PMT_PID) エントリを抽出
                    if (sec.section_bytes.size() >= 12) {
                        size_t prog_end = sec.section_bytes.size() - 4;
                        for (size_t k = 8; k + 4 <= prog_end; k += 4) {
                            uint16_t prog_num = static_cast<uint16_t>(
                                (sec.section_bytes.at(k) << 8) |
                                 sec.section_bytes.at(k + 1));
                            uint16_t pid = static_cast<uint16_t>(
                                ((sec.section_bytes.at(k + 2) & 0x1F) << 8) |
                                  sec.section_bytes.at(k + 3));
                            if (prog_num == 0 || pid == 0x1FFF) continue;

                            if (!target_service_id.has_value() ||
                                *target_service_id == prog_num)
                            {
                                auto& tr = candidate_pmts[pid];
                                tr.service_id = prog_num;
                            }
                        }
                    }
                } else if (!sec.crc_ok) {
                    ++out_index.validity.crc_errors;
                }
            }
        } else {
            auto it = candidate_pmts.find(h.pid);
            if (it != candidate_pmts.end()) {
                auto& tr = it->second;
                ++tr.packet_count;
                if (tr.last_cc.has_value()) {
                    uint8_t exp_cc = static_cast<uint8_t>((*tr.last_cc + 1) & 0x0F);
                    if (h.continuity_counter != exp_cc) {
                        ++tr.cc_discontinuities;
                    }
                }
                tr.last_cc = h.continuity_counter;

                auto sec_opt = tr.assembler.feed(idx, pkt);
                if (sec_opt.has_value()) {
                    const auto& sec = *sec_opt;
                    if (sec.table_id == 0x02 && sec.crc_ok) {
                        record_section_to_blocks(
                            sec, tr.occurrences, tr.blocks, tr.cur_block_ver);
                    } else if (!sec.crc_ok) {
                        ++tr.crc_errors;
                    }
                }
            }
        }
    }
    prog.update(out_index.total_packets);

    if (!out_index.pat_blocks.empty()) {
        out_index.pat_blocks.back().end_packet = out_index.total_packets;
    }

    // PATに記載された候補PMT PIDのうち、有効セクション出現数が最多のものを
    // 本編サービスPMTとして自動選択
    uint16_t best_pid = 0xFFFF;
    uint64_t best_occs = 0;
    for (auto& [pid, tr] : candidate_pmts) {
        if (!tr.occurrences.empty() && tr.occurrences.size() > best_occs) {
            best_occs = tr.occurrences.size();
            best_pid = pid;
        }
    }
    
    // 最初のPAT出現位置より前に存在したPMTパケットを先頭区間 (0 .. first_pat_pkt) から補完
    if (best_pid != 0xFFFF && !out_index.pat_occurrences.empty()) {
        const PacketIndex first_pat_pkt = out_index.pat_occurrences.front().packet_index;
        if (first_pat_pkt > 0) {
            std::vector<PsiPacketOccurrence> head_occs;
            PsiSectionAssembler head_asm;
            reader.seek_packet(0);
            for (PacketIndex idx = 0; idx < first_pat_pkt; ++idx) {
                const TsPacket* pkt_ptr = reader.read_next_packet();
                if (!pkt_ptr) break;
                const auto h = PacketHeader::parse(*pkt_ptr);
                if (h.sync_byte != TS_SYNC_BYTE || h.transport_error) continue;
                if (h.pid == best_pid) {
                    auto sec_opt = head_asm.feed(idx, *pkt_ptr);
                    if (sec_opt.has_value() && sec_opt->table_id == 0x02 && sec_opt->crc_ok) {
                        for (size_t i = 0; i < sec_opt->packet_indices.size(); ++i) {
                            head_occs.push_back(PsiPacketOccurrence{
                                sec_opt->packet_indices.at(i),
                                sec_opt->version_number,
                                sec_opt->packet_ccs.at(i),
                                static_cast<uint8_t>(i)
                            });
                        }
                    }
                }
            }
            if (!head_occs.empty()) {
                auto& best = candidate_pmts[best_pid];
                head_occs.insert(head_occs.end(), best.occurrences.begin(), best.occurrences.end());
                best.occurrences = std::move(head_occs);
                best.packet_count += static_cast<uint64_t>(best.occurrences.size()) - best.packet_count;
            }
        }
    }

    if (best_pid != 0xFFFF) {
        auto& best = candidate_pmts[best_pid];
        if (!best.blocks.empty()) {
            best.blocks.back().end_packet = out_index.total_packets;
        }
        out_index.has_pmt = true;
        out_index.pmt_pid = best_pid;
        out_index.service_id = best.service_id;
        out_index.pmt_occurrences = std::move(best.occurrences);
        out_index.pmt_blocks = std::move(best.blocks);
        out_index.validity.pmt_count = best.packet_count;
        out_index.validity.crc_errors += best.crc_errors;
        out_index.validity.cc_discontinuities += best.cc_discontinuities;
    }

    out_index.content_fingerprint = fnv_hash;
    out_index.validity.checked = true;
    out_index.validity.valid =
        (out_index.validity.pat_count > 0) &&
        (out_index.validity.pmt_count > 0) &&
        (out_index.validity.crc_errors == 0) &&
        (out_index.validity.cc_discontinuities == 0);

    if (!out_index.has_pmt) {
        out_index.validity.message = "NO_PMT_FOUND";
    } else if (out_index.validity.valid) {
        out_index.validity.message = "VALID";
    } else {
        out_index.validity.message = "INVALID (CRC or Continuity Error)";
    }

    return !out_index.pat_occurrences.empty() || out_index.total_packets > 0;
}

const PsiBlock* find_psi_block_at(
    const std::vector<PsiBlock>& blocks,
    PacketIndex pkt_idx) noexcept
{
    if (blocks.empty()) return nullptr;
    auto it = std::upper_bound(
        blocks.begin(), blocks.end(), pkt_idx,
        [](PacketIndex val, const PsiBlock& b) {
            return val < b.end_packet;
        });
    if (it != blocks.end() && pkt_idx >= it->start_packet) {
        return &(*it);
    }
    return &blocks.back();
}

const PsiPacketOccurrence* find_recorded_psi_occ(
    const std::vector<PsiPacketOccurrence>& occs,
    PacketIndex pkt_idx) noexcept
{
    if (occs.empty()) return nullptr;
    auto it = std::lower_bound(
        occs.begin(), occs.end(), pkt_idx,
        [](const PsiPacketOccurrence& o, PacketIndex val) {
            return o.packet_index < val;
        });
    if (it != occs.end() && it->packet_index == pkt_idx) {
        return &(*it);
    }
    return nullptr;
}

ValiditySummary verify_ts_psi_validity(
    const std::filesystem::path& ts_path,
    uint16_t expected_pmt_pid)
{
    ValiditySummary rep;
    rep.checked = true;

    FastTsReader reader;
    if (!reader.open(ts_path)) {
        rep.valid = false;
        rep.message = "Failed to open TS file for validity check.";
        return rep;
    }

    std::optional<uint8_t> last_pat_cc;
    std::optional<uint8_t> last_pmt_cc;
    PsiSectionAssembler pat_asm;
    PsiSectionAssembler pmt_asm;

    const PacketIndex total = reader.total_packets();
    for (PacketIndex i = 0; i < total; ++i) {
        const TsPacket* pkt_ptr = reader.read_next_packet();
        if (!pkt_ptr) break;
        const TsPacket& pkt = *pkt_ptr;

        const auto h = PacketHeader::parse(pkt);
        if (h.pid == PID_PAT) {
            ++rep.pat_count;
            if (last_pat_cc.has_value()) {
                uint8_t exp = static_cast<uint8_t>((*last_pat_cc + 1) & 0x0F);
                if (h.continuity_counter != exp) ++rep.cc_discontinuities;
            }
            last_pat_cc = h.continuity_counter;

            auto sec = pat_asm.feed(i, pkt);
            if (sec.has_value() && !sec->crc_ok) ++rep.crc_errors;
        } else if (expected_pmt_pid != 0xFFFF && h.pid == expected_pmt_pid) {
            ++rep.pmt_count;
            if (last_pmt_cc.has_value()) {
                uint8_t exp = static_cast<uint8_t>((*last_pmt_cc + 1) & 0x0F);
                if (h.continuity_counter != exp) ++rep.cc_discontinuities;
            }
            last_pmt_cc = h.continuity_counter;

            auto sec = pmt_asm.feed(i, pkt);
            if (sec.has_value() && !sec->crc_ok) ++rep.crc_errors;
        }
    }

    if (expected_pmt_pid == 0xFFFF) {
        rep.valid = (rep.pat_count > 0) &&
                    (rep.crc_errors == 0) &&
                    (rep.cc_discontinuities == 0);
        rep.message = rep.valid ? "VALID (NO_PMT_MODE)" : "INVALID (PAT Error)";
    } else {
        rep.valid = (rep.pat_count > 0) && (rep.pmt_count > 0) &&
                    (rep.crc_errors == 0) && (rep.cc_discontinuities == 0);
        rep.message = rep.valid ? "VALID" : "INVALID (CRC or Continuity Error)";
    }
    return rep;
}

} // namespace tsmerge
