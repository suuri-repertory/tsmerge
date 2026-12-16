/**
 * @file ts_matcher.cpp
 * @brief PCRアンカー同期、双方向一致展開、ギャップ内細粒度探索によるマージ計画構築の実装
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_matcher.hpp"
#include "ts_fast_io.hpp"
#include "ts_json.hpp"
#include "ts_psi_index.hpp"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <sstream>
#include <unordered_map>

namespace tsmerge {

namespace {

/// 33bit PCR (base * 300 + ext) の最大値
constexpr uint64_t MAX_PCR_VALUE = ((1ULL << 33) - 1ULL) * 300ULL + 299ULL;
/// 33bit PCR ラップアラウンド判定用の半周期値
constexpr uint64_t HALF_MAX_PCR_VALUE = MAX_PCR_VALUE / 2ULL;

/**
 * @brief 33bit PCR ラップアラウンドを考慮して2つのPCR値の符号付き差分 (pcr_1 - pcr_2) を計算する
 * @param[in] pcr_1 比較元PCR値 (27MHz単位)
 * @param[in] pcr_2 比較先PCR値 (27MHz単位)
 * @return int64_t 符号付きPCR差分（pcr_1 が進んでいれば正、遅れていれば負）
 */
inline int64_t subtract_pcr(uint64_t pcr_1, uint64_t pcr_2) noexcept {
    if (pcr_1 == pcr_2) return 0;
    if (pcr_1 > pcr_2) {
        uint64_t diff = pcr_1 - pcr_2;
        if (diff < HALF_MAX_PCR_VALUE) {
            return static_cast<int64_t>(diff);
        }
        return static_cast<int64_t>(diff) - static_cast<int64_t>(MAX_PCR_VALUE) - 1;
    } else {
        uint64_t diff = pcr_2 - pcr_1;
        if (diff < HALF_MAX_PCR_VALUE) {
            return -static_cast<int64_t>(diff);
        }
        return static_cast<int64_t>(MAX_PCR_VALUE) - static_cast<int64_t>(diff) + 1;
    }
}

/**
 * @brief TSファイル全体の対象PCR PIDの (パケット番号, PCR値) リストとPCRハッシュマップを1パスで構築する
 * @param[in,out] reader  入力TSリーダー
 * @param[in,out] pcr_pid 対象PCRのPID（PID_NULL の場合は最初に検出したPCR PIDを設定）
 * @param[out]    out_seq 出現順の (パケット番号, PCR値) リスト
 * @param[out]    out_map PCR値から最初のパケット番号を引くハッシュマップ
 * @return true  構築成功
 * @return false I/Oエラー
 */
bool collect_pcr_index(
    FastTsReader& reader,
    uint16_t& pcr_pid,
    std::vector<std::pair<PacketIndex, uint64_t>>& out_seq,
    std::unordered_map<uint64_t, PacketIndex>& out_map,
    int progress_step = 0,
    const std::string& label = "Indexing PCR")
{
    out_seq.clear();
    out_map.clear();
    const PacketIndex total = reader.total_packets();
    out_seq.reserve(static_cast<size_t>(total / 300 + 16));
    out_map.reserve(static_cast<size_t>(total / 300 + 16));

    ProgressReporter prog(label, total, progress_step);
    if (!reader.seek_packet(0)) return false;
    for (PacketIndex idx = 0; idx < total; ++idx) {
        if ((idx & 0x3FFFULL) == 0) prog.update(idx);
        const TsPacket* p = reader.read_next_packet();
        if (!p) return false;
        const auto h = PacketHeader::parse(*p);
        if (h.sync_byte != TS_SYNC_BYTE) continue;
        auto pcr_opt = extract_pcr(*p);
        if (pcr_opt.has_value()) {
            if (pcr_pid == PID_NULL) pcr_pid = h.pid;
            if (h.pid == pcr_pid) {
                out_seq.emplace_back(idx, *pcr_opt);
                out_map.emplace(*pcr_opt, idx);
            }
        }
    }
    prog.update(total);
    return true;
}

/**
 * @brief 2つのTSパケットが同一内容（または同一PID・同一CC・同一PCR時刻のPCRパケット）かを判定する
 * @param[in] p1 ファイル1側のTSパケット
 * @param[in] p2 ファイル2側のTSパケット
 * @return true  同一パケットとみなせる場合
 * @return false 異なるパケットの場合
 */
inline bool is_same_ts_packet(const TsPacket& p1, const TsPacket& p2) {
    if (std::memcmp(p1.data(), p2.data(), TS_PACKET_SIZE) == 0) {
        return true;
    }
    const auto h1 = PacketHeader::parse(p1);
    const auto h2 = PacketHeader::parse(p2);
    if (h1.pid == h2.pid && h1.continuity_counter == h2.continuity_counter) {
        auto pcr1 = extract_pcr(p1);
        auto pcr2 = extract_pcr(p2);
        if (pcr1.has_value() && pcr2.has_value() && *pcr1 == *pcr2) {
            return true;
        }
    }
    return false;
}

/**
 * @brief 両ファイル間で188バイト完全一致する連続パケット区間を表す内部構造体
 */
struct RawMatchSpan {
    PacketIndex in1_start = 0; ///< ファイル1側の開始パケット番号
    PacketIndex in2_start = 0; ///< ファイル2側の開始パケット番号
    PacketIndex length = 0;    ///< 連続一致パケット長
};

/**
 * @brief 一致パケット位置から前方(+1)または後方(-1)へ走査し、最初に不一致となる境界位置を特定する
 * @param[in,out] r1           入力ファイル1のTSリーダー
 * @param[in,out] r2           入力ファイル2のTSリーダー
 * @param[in]     start1       ファイル1の走査開始パケット番号
 * @param[in]     start2       ファイル2の走査開始パケット番号
 * @param[in]     limit1       ファイル1の走査限界パケット番号（前方時は排他上限、後方時は包含下限）
 * @param[in]     limit2       ファイル2の走査限界パケット番号（前方時は排他上限、後方時は包含下限）
 * @param[in]     direction    走査方向（+1: 前方へ展開, -1: 後方へ展開）
 * @param[out]    out_unmatch1 検出されたファイル1側の境界パケット番号
 * @param[out]    out_unmatch2 検出されたファイル2側の境界パケット番号
 * @return true  走査完了
 * @return false I/Oエラー
 */
bool get_unmatch_packet(
    FastTsReader& r1,
    FastTsReader& r2,
    PacketIndex start1,
    PacketIndex start2,
    PacketIndex limit1,
    PacketIndex limit2,
    int direction,
    PacketIndex& out_unmatch1,
    PacketIndex& out_unmatch2)
{
    PacketIndex p1 = start1;
    PacketIndex p2 = start2;

    while (true) {
        if (direction > 0) {
            if (p1 >= limit1 || p2 >= limit2) break;
        } else {
            if (p1 < limit1 || p2 < limit2) break;
        }

        if (!r1.seek_packet(p1) || !r2.seek_packet(p2)) return false;
        const TsPacket* pkt1 = r1.peek_packet();
        const TsPacket* pkt2 = r2.peek_packet();
        if (!pkt1 || !pkt2) return false;

        if (!is_same_ts_packet(*pkt1, *pkt2)) {
            break;
        }

        if (direction > 0) {
            ++p1;
            ++p2;
        } else {
            if (p1 == 0 || p2 == 0) {
                out_unmatch1 = p1;
                out_unmatch2 = p2;
                return true;
            }
            --p1;
            --p2;
        }
    }

    out_unmatch1 = p1;
    out_unmatch2 = p2;
    return true;
}

/**
 * @brief 188バイトTSパケット全体の64bit FNV-1aハッシュ値を計算する
 * @param[in] pkt ハッシュ計算対象のTSパケット
 * @return uint64_t 64bitハッシュ値
 */
inline uint64_t hash_ts_packet(const TsPacket& pkt) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < TS_PACKET_SIZE; i += 8) {
        uint64_t chunk = 0;
        size_t copy_len = std::min<size_t>(8, TS_PACKET_SIZE - i);
        std::memcpy(&chunk, pkt.data() + i, copy_len);
        h ^= chunk;
        h *= 1099511628211ULL;
    }
    return h;
}

/**
 * @brief PCRアンカー一致区間同士の隙間（未一致ギャップ）内から一致区間を高速回収する
 *
 * 狭いギャップ（<=1000パケット）は1パケット単位のハッシュで映像・音声を精密回収し、
 * 広い未一致ゾーン（>1000パケット）は連続16パケット単位のブロックハッシュと反復除外により
 * 64MBバッファのスラッシング（遠距離シーク多発）を完全に防止して O(N+M) で高速処理する。
 *
 * @param[in,out] r1          入力ファイル1のTSリーダー
 * @param[in,out] r2          入力ファイル2のTSリーダー
 * @param[in]     zone_start1 ファイル1側のギャップ開始パケット番号
 * @param[in]     zone_end1   ファイル1側のギャップ終了パケット番号（排他）
 * @param[in]     zone_start2 ファイル2側のギャップ開始パケット番号
 * @param[in]     zone_end2   ファイル2側のギャップ終了パケット番号（排他）
 * @param[in,out] out_spans   回収された一致区間リストの追記先
 * @return true  探索完了
 * @return false I/Oエラー
 */
bool match_in_unmatch_zone(
    FastTsReader& r1,
    FastTsReader& r2,
    PacketIndex zone_start1,
    PacketIndex zone_end1,
    PacketIndex zone_start2,
    PacketIndex zone_end2,
    std::vector<RawMatchSpan>& out_spans)
{
    if (zone_start1 >= zone_end1 || zone_start2 >= zone_end2) return true;

    const PacketIndex span1 = zone_end1 - zone_start1;
    const PacketIndex span2 = zone_end2 - zone_start2;
    const bool is_narrow_gap = (span1 <= 1000 && span2 <= 1000);
    const size_t min_consecutive = is_narrow_gap ? 1 : 16;

    if (span1 < min_consecutive || span2 < min_consecutive) return true;

    // 狭い隙間（<=1000パケット）はハッシュマップ生成コストを避けて直接比較で高速回収
    if (is_narrow_gap) {
        PacketIndex cur1 = zone_start1;
        PacketIndex cur2 = zone_start2;
        while (cur1 < zone_end1 && cur2 < zone_end2) {
            if (!r1.seek_packet(cur1)) return false;
            const TsPacket* pkt1 = r1.peek_packet();
            if (!pkt1) return false;
            const auto h1 = PacketHeader::parse(*pkt1);
            if (h1.pid == PID_NULL || h1.pid == PID_PAT) { ++cur1; continue; }

            PacketIndex matched_i2 = zone_end2;
            for (PacketIndex i2 = cur2; i2 < zone_end2; ++i2) {
                if (!r2.seek_packet(i2)) return false;
                const TsPacket* pkt2 = r2.peek_packet();
                if (pkt2 && std::memcmp(pkt1->data(), pkt2->data(), TS_PACKET_SIZE) == 0) {
                    matched_i2 = i2;
                    break;
                }
            }
            if (matched_i2 >= zone_end2) { ++cur1; continue; }

            PacketIndex u1 = cur1, u2 = matched_i2;
            if (!get_unmatch_packet(r1, r2, cur1, matched_i2, zone_end1, zone_end2, +1, u1, u2)) return false;
            if (u1 > cur1) out_spans.push_back(RawMatchSpan{cur1, matched_i2, u1 - cur1});
            cur1 = u1;
            cur2 = u2;
        }
        return true;
    }

    // 広い未一致ゾーンでは、16パケット連続ブロックのハッシュを登録して定型パケットの誤爆・シーク嵐を防止
    std::unordered_map<uint64_t, std::vector<PacketIndex>> hash_to_pos2;
    hash_to_pos2.reserve(static_cast<size_t>(span2 / (is_narrow_gap ? 1 : 4) + 16));

    if (!r2.seek_packet(zone_start2)) return false;
    std::vector<uint64_t> pkt_hashes2;
    pkt_hashes2.reserve(static_cast<size_t>(span2));
    for (PacketIndex i2 = zone_start2; i2 < zone_end2; ++i2) {
        const TsPacket* pkt2 = r2.read_next_packet();
        if (!pkt2) return false;
        const auto h2 = PacketHeader::parse(*pkt2);
        uint64_t hv = (h2.pid == PID_NULL || h2.pid == PID_PAT) ? 0ULL : hash_ts_packet(*pkt2);
        pkt_hashes2.push_back(hv);
    }

    // 連続16パケット（3,008バイト）のローリング連結ハッシュを構築し、
    // 16回超出現する定型パケット群は誤検出防止のため除外
    const PacketIndex limit_idx2 = span2 - min_consecutive + 1;
    for (PacketIndex offset2 = 0; offset2 < limit_idx2; ++offset2) {
        uint64_t first_hv = pkt_hashes2.at(static_cast<size_t>(offset2));
        if (first_hv == 0ULL) continue;
        uint64_t comb = first_hv;
        for (size_t k = 1; k < min_consecutive; ++k) {
            comb = (comb * 1099511628211ULL) ^ pkt_hashes2.at(static_cast<size_t>(offset2 + k));
        }
        auto& vec = hash_to_pos2[comb];
        if (vec.size() <= 16) {
            vec.push_back(zone_start2 + offset2);
        }
    }
    pkt_hashes2.clear();
    pkt_hashes2.shrink_to_fit();

    if (!r1.seek_packet(zone_start1)) return false;
    std::vector<uint64_t> pkt_hashes1;
    pkt_hashes1.reserve(static_cast<size_t>(span1));
    for (PacketIndex i1 = zone_start1; i1 < zone_end1; ++i1) {
        const TsPacket* pkt1 = r1.read_next_packet();
        if (!pkt1) return false;
        const auto h1 = PacketHeader::parse(*pkt1);
        uint64_t hv = (h1.pid == PID_NULL || h1.pid == PID_PAT) ? 0ULL : hash_ts_packet(*pkt1);
        pkt_hashes1.push_back(hv);
    }

    PacketIndex cur1 = zone_start1;
    PacketIndex cur2 = zone_start2;
    const PacketIndex end_limit1 = zone_end1 - min_consecutive + 1;

    while (cur1 < end_limit1 && cur2 < zone_end2) {
        size_t off1 = static_cast<size_t>(cur1 - zone_start1);
        uint64_t first_hv = pkt_hashes1.at(off1);
        if (first_hv == 0ULL) {
            ++cur1;
            continue;
        }
        uint64_t comb = first_hv;
        for (size_t k = 1; k < min_consecutive; ++k) {
            comb = (comb * 1099511628211ULL) ^ pkt_hashes1.at(off1 + k);
        }

        auto it = hash_to_pos2.find(comb);
        if (it == hash_to_pos2.end() || it->second.size() > 16) {
            ++cur1;
            continue;
        }

        const auto& cand_list = it->second;
        auto cand_it = std::lower_bound(cand_list.begin(), cand_list.end(), cur2);
        PacketIndex matched_i2 = zone_end2;

        for (; cand_it != cand_list.end(); ++cand_it) {
            PacketIndex i2 = *cand_it;
            if (i2 + min_consecutive > zone_end2) break;
            bool all_ok = true;
            for (size_t k = 0; k < min_consecutive; ++k) {
                if (!r1.seek_packet(cur1 + k) || !r2.seek_packet(i2 + k)) return false;
                const TsPacket* np1 = r1.peek_packet();
                const TsPacket* np2 = r2.peek_packet();
                if (!np1 || !np2 || std::memcmp(np1->data(), np2->data(), TS_PACKET_SIZE) != 0) {
                    all_ok = false;
                    break;
                }
            }
            if (all_ok) {
                matched_i2 = i2;
                break;
            }
        }

        if (matched_i2 >= zone_end2) {
            ++cur1;
            continue;
        }

        PacketIndex u1 = cur1;
        PacketIndex u2 = matched_i2;
        if (!get_unmatch_packet(r1, r2, cur1, matched_i2, zone_end1, zone_end2, +1, u1, u2)) {
            return false;
        }
        if (u1 > cur1) {
            out_spans.push_back(RawMatchSpan{cur1, matched_i2, u1 - cur1});
        }
        cur1 = u1;
        cur2 = u2;
    }
    return true;
}

/**
 * @brief マージ計画のセグメント一覧へ新規セグメントを追記する（同一属性の連続区間は自動統合）
 * @param[in,out] segments      追記先のセグメント配列
 * @param[in]     src           データ供給元種別
 * @param[in]     in1_start     ファイル1側の対応開始パケット番号
 * @param[in]     in2_start     ファイル2側の対応開始パケット番号
 * @param[in]     length        セグメントのパケット長
 * @param[in]     is_forced     強制マージ区間であるか
 * @param[in]     forced_reason 強制マージ理由（is_forced==false時は自動的に空文字を設定）
 */
void append_segment(
    std::vector<MergeSegment>& segments,
    MergeSource src,
    PacketIndex in1_start,
    PacketIndex in2_start,
    PacketIndex length,
    bool is_forced = false,
    const std::string& forced_reason = "")
{
    if (length == 0) return;
    const std::string actual_reason = is_forced ? forced_reason : "";

    if (!segments.empty()) {
        auto& last = segments.back();
        bool same_type = (last.source == src) &&
                         (last.is_forced == is_forced) &&
                         (last.reason == actual_reason);
        bool contiguous = false;
        if (src == MergeSource::BothMatched) {
            contiguous = (last.in1_start + last.length == in1_start) &&
                         (last.in2_start + last.length == in2_start);
        } else if (src == MergeSource::File1Only) {
            contiguous = (last.in1_start + last.length == in1_start);
        } else {
            contiguous = (last.in2_start + last.length == in2_start);
        }

        if (same_type && contiguous) {
            last.length += length;
            return;
        }
    }

    PacketIndex out_start = segments.empty()
        ? 0
        : (segments.back().out_start + segments.back().length);

    MergeSegment seg;
    seg.source = src;
    seg.out_start = out_start;
    seg.in1_start = in1_start;
    seg.in2_start = in2_start;
    seg.length = length;
    seg.is_forced = is_forced;
    seg.reason = actual_reason;
    segments.push_back(seg);
}

} // namespace

ForcedPriorityDecision decide_forced_priority_order(
    const FilePsiIndex& psi1,
    const FilePsiIndex& psi2)
{
    ForcedPriorityDecision dec;
    std::ostringstream oss;

    if (psi1.has_pmt != psi2.has_pmt) {
        dec.file1_first = psi1.has_pmt;
        dec.rule_name = "has_valid_pmt";
        dec.detail = dec.file1_first ? "only_file1_has_pmt" : "only_file2_has_pmt";
        return dec;
    }

    if (psi1.total_packets != psi2.total_packets) {
        dec.file1_first = (psi1.total_packets > psi2.total_packets);
        dec.rule_name = "larger_total_packets";
        oss << "file1_packets=" << psi1.total_packets
            << ", file2_packets=" << psi2.total_packets;
        dec.detail = oss.str();
        return dec;
    }

    size_t psi_cnt1 = psi1.pat_occurrences.size() + psi1.pmt_occurrences.size();
    size_t psi_cnt2 = psi2.pat_occurrences.size() + psi2.pmt_occurrences.size();
    if (psi_cnt1 != psi_cnt2) {
        dec.file1_first = (psi_cnt1 > psi_cnt2);
        dec.rule_name = "more_valid_psi_packets";
        oss << "file1_psi=" << psi_cnt1 << ", file2_psi=" << psi_cnt2;
        dec.detail = oss.str();
        return dec;
    }

    if (psi1.first_pcr.has_value() != psi2.first_pcr.has_value()) {
        dec.file1_first = psi1.first_pcr.has_value();
        dec.rule_name = "has_valid_first_pcr";
        dec.detail = dec.file1_first ? "only_file1_has_pcr" : "only_file2_has_pcr";
        return dec;
    }
    if (psi1.first_pcr.has_value() && psi2.first_pcr.has_value() &&
        *psi1.first_pcr != *psi2.first_pcr)
    {
        dec.file1_first = (*psi1.first_pcr < *psi2.first_pcr);
        dec.rule_name = "earlier_first_pcr";
        oss << "file1_pcr=" << *psi1.first_pcr
            << ", file2_pcr=" << *psi2.first_pcr;
        dec.detail = oss.str();
        return dec;
    }

    dec.file1_first = (psi1.content_fingerprint >= psi2.content_fingerprint);
    dec.rule_name = "content_fingerprint_tiebreak";
    oss << "fp1=" << psi1.content_fingerprint
        << ", fp2=" << psi2.content_fingerprint;
    dec.detail = oss.str();
    return dec;
}

bool build_merge_plan(
    const AppConfig& cfg,
    MergePlan& out_plan)
{
    out_plan = MergePlan{};
    out_plan.generator_exe = cfg.exe_info;
    out_plan.file1_path = cfg.file1;
    out_plan.file2_path = cfg.file2;
    out_plan.merged_path = cfg.out_merged;
    out_plan.json_info_path = cfg.out_json;

    out_plan.index1_json_path = cfg.index1_json.empty()
        ? std::filesystem::path(cfg.file1.wstring() + L".index.json")
        : cfg.index1_json;
    out_plan.index2_json_path = cfg.index2_json.empty()
        ? std::filesystem::path(cfg.file2.wstring() + L".index.json")
        : cfg.index2_json;

    std::cout << "[1/5] Indexing PAT/PMT/PCR in single pass...\n";

    if (!cfg.index1_json.empty()) {
        std::cout << "  [1/5 - File 1] Loading pre-scanned index: \"" << path_str(out_plan.index1_json_path) << "\"\n";
        if (!load_prescan_index_json(out_plan.index1_json_path, out_plan.psi1)) return false;
    } else {
        std::cout << "  [1/5 - File 1] Scanning: \"" << path_str(cfg.file1) << "\"\n";
        if (!build_file_psi_index(
                cfg.file1, cfg.service_id, out_plan.psi1,
                cfg.progress_step_percent, "Indexing file1")) return false;
        if (!save_prescan_index_json(out_plan.index1_json_path, cfg.exe_info, out_plan.psi1)) {
            std::cerr << "Error: Failed to write index JSON for file1: "
                      << path_str(out_plan.index1_json_path) << "\n";
            return false;
        }
    }

    std::optional<uint16_t> svc_hint = cfg.service_id;
    if (!svc_hint.has_value() && out_plan.psi1.service_id != 0xFFFF) {
        svc_hint = out_plan.psi1.service_id;
    }

    if (!cfg.index2_json.empty()) {
        std::cout << "  [1/5 - File 2] Loading pre-scanned index: \"" << path_str(out_plan.index2_json_path) << "\"\n";
        if (!load_prescan_index_json(out_plan.index2_json_path, out_plan.psi2)) return false;
    } else {
        std::cout << "  [1/5 - File 2] Scanning: \"" << path_str(cfg.file2) << "\"\n";
        if (!build_file_psi_index(
                cfg.file2, svc_hint, out_plan.psi2,
                cfg.progress_step_percent, "Indexing file2")) return false;
        if (!save_prescan_index_json(out_plan.index2_json_path, cfg.exe_info, out_plan.psi2)) {
            std::cerr << "Error: Failed to write index JSON for file2: "
                      << path_str(out_plan.index2_json_path) << "\n";
            return false;
        }
    }

    if (!out_plan.psi1.has_pmt || !out_plan.psi2.has_pmt) {
        std::cout << "  -> Warning: One or both files have NO PMT ("
                  << "file1_pmt=" << (out_plan.psi1.has_pmt ? "YES" : "NO")
                  << ", file2_pmt=" << (out_plan.psi2.has_pmt ? "YES" : "NO")
                  << ").\n";
    }

    out_plan.target_service_id = out_plan.psi1.has_pmt
        ? out_plan.psi1.service_id
        : out_plan.psi2.service_id;

    const auto prio = decide_forced_priority_order(out_plan.psi1, out_plan.psi2);
    out_plan.priority_winner = prio.file1_first ? "file1" : "file2";
    out_plan.priority_reason = prio.rule_name + " (" + prio.detail + ")";

    FastTsReader r1;
    FastTsReader r2;
    if (!r1.open(cfg.file1) || !r2.open(cfg.file2)) {
        std::cerr << "Error: Failed to open input TS files for matching.\n";
        return false;
    }

    std::cout << "[2/5] Synchronizing PCR anchors and matching packets...\n";

    const PacketIndex tot1 = r1.total_packets();
    const PacketIndex tot2 = r2.total_packets();
    ProgressReporter match_prog("Matching (PCR sync)", tot1, cfg.progress_step_percent);

    uint16_t pcr_pid = out_plan.psi1.pcr_pid;
    std::vector<std::pair<PacketIndex, uint64_t>> pcr_seq1 = out_plan.psi1.pcr_anchors;
    std::vector<std::pair<PacketIndex, uint64_t>> pcr_seq2 = out_plan.psi2.pcr_anchors;
    std::unordered_map<uint64_t, PacketIndex> pcr_map1, pcr_map2;

    if (pcr_seq1.empty() || pcr_seq2.empty()) {
        pcr_pid = PID_NULL;
        if (!collect_pcr_index(r1, pcr_pid, pcr_seq1, pcr_map1, cfg.progress_step_percent, "Scanning PCR file1") ||
            !collect_pcr_index(r2, pcr_pid, pcr_seq2, pcr_map2, cfg.progress_step_percent, "Scanning PCR file2")) {
            std::cerr << "Error: Failed to index PCR packets.\n";
            return false;
        }
    } else {
        pcr_map2.reserve(pcr_seq2.size());
        for (const auto& [pkt_idx, pcr_val] : pcr_seq2) {
            pcr_map2.emplace(pcr_val, pkt_idx);
        }
    }

    std::vector<RawMatchSpan> anchor_spans;
    PacketIndex prev_end1 = 0;
    PacketIndex prev_end2 = 0;

    // [Step 2-A] 事前収集済みPCR一致点を起点に、後方(-1)・前方(+1)へ188バイト一致区間を展開して
    // 大枠の matched zone を確定
    for (const auto& [pcr_pkt1, pcr_val] : pcr_seq1) {
        if (pcr_pkt1 < prev_end1) continue;
        match_prog.update(pcr_pkt1);

        auto it2 = pcr_map2.find(pcr_val);
        if (it2 == pcr_map2.end()) continue;
        PacketIndex pcr_pkt2 = it2->second;
        if (pcr_pkt2 < prev_end2) continue;

        PacketIndex back1 = pcr_pkt1;
        PacketIndex back2 = pcr_pkt2;
        if (!get_unmatch_packet(r1, r2, pcr_pkt1, pcr_pkt2, prev_end1, prev_end2, -1, back1, back2)) {
            return false;
        }
        PacketIndex span_start1 = back1;
        PacketIndex span_start2 = back2;
        // 後方展開が不一致パケットで止まった場合は +1 戻し、下限（prev_end）に到達した場合は
        // 一致可否を直接確認して開始位置を確定
        if (back1 > prev_end1 && back2 > prev_end2) {
            span_start1 = back1 + 1;
            span_start2 = back2 + 1;
        } else {
            if (!r1.seek_packet(back1) || !r2.seek_packet(back2)) return false;
            const TsPacket* bp1 = r1.peek_packet();
            const TsPacket* bp2 = r2.peek_packet();
            if (bp1 && bp2 && std::memcmp(bp1->data(), bp2->data(), TS_PACKET_SIZE) == 0) {
                span_start1 = back1;
                span_start2 = back2;
            } else {
                span_start1 = back1 + 1;
                span_start2 = back2 + 1;
            }
        }

        PacketIndex fwd1 = pcr_pkt1;
        PacketIndex fwd2 = pcr_pkt2;
        if (!get_unmatch_packet(r1, r2, pcr_pkt1, pcr_pkt2, tot1, tot2, +1, fwd1, fwd2)) {
            return false;
        }

        if (span_start1 < prev_end1) {
            PacketIndex shift = prev_end1 - span_start1;
            span_start1 += shift;
            span_start2 += shift;
        }
        if (span_start2 < prev_end2) {
            PacketIndex shift = prev_end2 - span_start2;
            span_start1 += shift;
            span_start2 += shift;
        }

        if (fwd1 > span_start1 && fwd2 > span_start2) {
            anchor_spans.push_back(RawMatchSpan{span_start1, span_start2, fwd1 - span_start1});
            prev_end1 = fwd1;
            prev_end2 = fwd2;
        }
    }
    match_prog.update(tot1);
    
    // [Step 2-B] 隣接する matched zone 同士の隙間（unmatched zone）からハッシュ索引・直接比較により
    // 断片一致を回収
    std::vector<RawMatchSpan> all_matches;
    PacketIndex cur1 = 0;
    PacketIndex cur2 = 0;
    ProgressReporter gap_prog("Refining gaps", anchor_spans.size(), cfg.progress_step_percent);

    for (size_t i = 0; i < anchor_spans.size(); ++i) {
        if ((i & 0x3FFULL) == 0) gap_prog.update(i);
        const auto& sp = anchor_spans.at(i);
        if (sp.in1_start > cur1 && sp.in2_start > cur2) {
            if (!match_in_unmatch_zone(r1, r2, cur1, sp.in1_start, cur2, sp.in2_start, all_matches)) {
                return false;
            }
        }
        all_matches.push_back(sp);
        cur1 = sp.in1_start + sp.length;
        cur2 = sp.in2_start + sp.length;
    }
    gap_prog.update(anchor_spans.size());
    if (cur1 < tot1 && cur2 < tot2) {
        if (!match_in_unmatch_zone(r1, r2, cur1, tot1, cur2, tot2, all_matches)) {
            return false;
        }
    }

    // [Step 2-C] 確定した全一致区間と残存ギャップ（片側空=通常補完、双方1〜4pkt=PSI微差保全、
    // 5pkt以上=Forced Merge）からセグメント列を構築
    PacketIndex pos1 = 0;
    PacketIndex pos2 = 0;

    for (const auto& raw_m : all_matches) {
        RawMatchSpan m = raw_m;
        if (m.in1_start < pos1) {
            PacketIndex skip = pos1 - m.in1_start;
            if (skip >= m.length) continue;
            m.in1_start += skip;
            m.in2_start += skip;
            m.length -= skip;
        }
        if (m.in2_start < pos2) {
            PacketIndex skip = pos2 - m.in2_start;
            if (skip >= m.length) continue;
            m.in1_start += skip;
            m.in2_start += skip;
            m.length -= skip;
        }

        PacketIndex gap1 = m.in1_start - pos1;
        PacketIndex gap2 = m.in2_start - pos2;

        if (gap1 > 0 && gap2 == 0) {
            append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2, gap1);
        } else if (gap2 > 0 && gap1 == 0) {
            append_segment(out_plan.segments, MergeSource::File2Only, pos1, pos2, gap2);
        } else if (gap1 > 0 && gap2 > 0) {
            bool is_minor_psi_diff = (gap1 <= 4 && gap2 <= 4);
            if (!is_minor_psi_diff) {
                out_plan.used_forced_merge = true;
            }
            std::string order_str = prio.file1_first ? "file1_then_file2" : "file2_then_file1";
            size_t s_idx = out_plan.segments.size();
            PacketIndex o_pos = out_plan.segments.empty()
                ? 0 : (out_plan.segments.back().out_start + out_plan.segments.back().length);

            if (prio.file1_first) {
                append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2, gap1, !is_minor_psi_diff, prio.rule_name);
                append_segment(out_plan.segments, MergeSource::File2Only, pos1 + gap1, pos2, gap2, !is_minor_psi_diff, prio.rule_name);
            } else {
                append_segment(out_plan.segments, MergeSource::File2Only, pos1, pos2, gap2, !is_minor_psi_diff, prio.rule_name);
                append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2 + gap2, gap1, !is_minor_psi_diff, prio.rule_name);
            }
            if (!is_minor_psi_diff) {
                out_plan.forced_records.push_back(ForcedMergeRecord{
                    s_idx, o_pos, gap1 + gap2, order_str, prio.rule_name, prio.detail
                });
            }
        }

        append_segment(out_plan.segments, MergeSource::BothMatched, m.in1_start, m.in2_start, m.length);
        pos1 = m.in1_start + m.length;
        pos2 = m.in2_start + m.length;
    }

    PacketIndex rem1 = (tot1 > pos1) ? (tot1 - pos1) : 0;
    PacketIndex rem2 = (tot2 > pos2) ? (tot2 - pos2) : 0;

    if (rem1 > 0 && rem2 == 0) {
        append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2, rem1);
    } else if (rem2 > 0 && rem1 == 0) {
        append_segment(out_plan.segments, MergeSource::File2Only, pos1, pos2, rem2);
    } else if (rem1 > 0 && rem2 > 0) {
        out_plan.used_forced_merge = true;
        size_t s_idx = out_plan.segments.size();
        PacketIndex o_pos = out_plan.segments.empty()
            ? 0 : (out_plan.segments.back().out_start + out_plan.segments.back().length);
        PacketIndex max_tot = std::max(tot1, tot2);
        double tail_ratio = (max_tot > 0)
            ? static_cast<double>(std::max(rem1, rem2)) / static_cast<double>(max_tot) : 0.0;

        if (cfg.guard_tail && tail_ratio >= cfg.max_unaligned_ratio) {
            out_plan.dropped_unaligned_tail = true;
            std::string rule = prio.rule_name + "_tail_guarded_single";
            std::string order_str = prio.file1_first
                ? "file1_only_dropped_file2_tail" : "file2_only_dropped_file1_tail";
            if (prio.file1_first) {
                append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2, rem1, true, rule);
            } else {
                append_segment(out_plan.segments, MergeSource::File2Only, pos1, pos2, rem2, true, rule);
            }
            out_plan.forced_records.push_back(ForcedMergeRecord{
                s_idx, o_pos, prio.file1_first ? rem1 : rem2, order_str, rule, prio.detail
            });
        } else {
            std::string rule = prio.rule_name + "_tail";
            std::string order_str = prio.file1_first ? "file1_then_file2" : "file2_then_file1";
            if (prio.file1_first) {
                append_segment(out_plan.segments, MergeSource::File1Only, pos1, pos2, rem1, true, rule);
                append_segment(out_plan.segments, MergeSource::File2Only, tot1, pos2, rem2, true, rule);
            } else {
                append_segment(out_plan.segments, MergeSource::File2Only, pos1, pos2, rem2, true, rule);
                append_segment(out_plan.segments, MergeSource::File1Only, pos1, tot2, rem1, true, rule);
            }
            out_plan.forced_records.push_back(ForcedMergeRecord{
                s_idx, o_pos, rem1 + rem2, order_str, rule, prio.detail
            });
        }
    }

    if (!out_plan.segments.empty()) {
        const auto& last = out_plan.segments.back();
        out_plan.merged_total_packets = last.out_start + last.length;
        out_plan.last_packet_source_file = (last.source == MergeSource::File2Only) ? 2 : 1;
    }

    return out_plan.merged_total_packets > 0;
}

} // namespace tsmerge


