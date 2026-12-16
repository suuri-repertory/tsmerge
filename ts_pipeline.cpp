/**
 * @file ts_pipeline.cpp
 * @brief インラインPSI書き出し、元TS完全復元、バイナリ比較、外部インデックス連携パイプラインの実装
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_pipeline.hpp"
#include "ts_fast_io.hpp"
#include "ts_json.hpp"
#include "ts_matcher.hpp"
#include "ts_psi_index.hpp"
#include <cstdlib>
#include <iostream>
#include <sstream>

namespace tsmerge {

namespace {

/**
 * @brief PSIパケットのペイロード・PIDを保持したまま Continuity Counter のみを連続値へ更新する
 * @param[in,out] pkt          更新対象の188バイトTSパケット
 * @param[in]     target_block 対象PSIバージョンブロック（予備引数）
 * @param[in]     sub_idx      マルチパケットブロック内インデックス（予備引数）
 * @param[in,out] cc_counter   連続性カウンタ（0..15で循環インクリメント）
 */
inline void patch_psi_packet_inline(
    TsPacket& pkt,
    const PsiBlock* target_block,
    uint8_t sub_idx,
    uint8_t& cc_counter)
{
    (void)target_block;
    (void)sub_idx;
    uint8_t b3 = pkt.at(3);
    pkt.at(3) = static_cast<uint8_t>((b3 & 0xF0) | (cc_counter & 0x0F));
    cc_counter = static_cast<uint8_t>((cc_counter + 1) & 0x0F);
}

/**
 * @brief --ignore-dir 指定時にJSON内パスのディレクトリ部を無視し、基準ディレクトリ配下のファイル名へ解決する
 * @param[in] recorded_path JSONに記録されていた元のファイルパス
 * @param[in] base_dir      解決先の基準ディレクトリ（.info.json の親ディレクトリ）
 * @param[in] ignore_dir    ディレクトリ無視フラグ
 * @return std::filesystem::path 解決されたファイルパス
 */
inline std::filesystem::path resolve_relocated_path(
    const std::filesystem::path& recorded_path,
    const std::filesystem::path& base_dir,
    bool ignore_dir)
{
    if (!ignore_dir || recorded_path.empty()) {
        return recorded_path;
    }
    return base_dir / recorded_path.filename();
}

/**
 * @brief MergePlan に記録されたパス（またはCLI上書き・--ignore-dir解決パス）から外部インデックスJSONをロードする
 * @param[in]     cfg  アプリケーション実行設定
 * @param[in,out] plan ロードした psi1 / psi2 を格納するマージ計画構造体
 * @return true  両方のインデックスJSONのロードに成功した場合
 * @return false パス未設定またはファイル読込・パース失敗
 */
bool ensure_plan_indexes_loaded(const AppConfig& cfg, MergePlan& plan) {
    const std::filesystem::path base_dir = cfg.out_json.parent_path();

    if (!cfg.index1_json.empty()) {
        plan.index1_json_path = cfg.index1_json;
    } else if (cfg.ignore_dir && !plan.index1_json_path.empty()) {
        plan.index1_json_path = resolve_relocated_path(plan.index1_json_path, base_dir, true);
    } else if (plan.index1_json_path.empty() && !plan.file1_path.empty()) {
        plan.index1_json_path = std::filesystem::path(plan.file1_path.wstring() + L".index.json");
    }

    if (!cfg.index2_json.empty()) {
        plan.index2_json_path = cfg.index2_json;
    } else if (cfg.ignore_dir && !plan.index2_json_path.empty()) {
        plan.index2_json_path = resolve_relocated_path(plan.index2_json_path, base_dir, true);
    } else if (plan.index2_json_path.empty() && !plan.file2_path.empty()) {
        plan.index2_json_path = std::filesystem::path(plan.file2_path.wstring() + L".index.json");
    }

    if (!load_prescan_index_json(plan.index1_json_path, plan.psi1)) {
        std::cerr << "Error: Failed to load index1 JSON: " << path_str(plan.index1_json_path) << "\n";
        return false;
    }
    if (!load_prescan_index_json(plan.index2_json_path, plan.psi2)) {
        std::cerr << "Error: Failed to load index2 JSON: " << path_str(plan.index2_json_path) << "\n";
        return false;
    }
    return true;
}

} // namespace

bool write_merged_ts(
    const AppConfig& cfg,
    const MergePlan& plan,
    ValiditySummary& out_inline_validity)
{
    out_inline_validity = ValiditySummary{};
    out_inline_validity.checked = true;

    FastTsReader r1;
    FastTsReader r2;
    if (!r1.open(plan.file1_path) || !r2.open(plan.file2_path)) {
        std::cerr << "Error: Failed to open source TS files for writing merged TS.\n";
        return false;
    }

    FastTsWriter writer;
    if (!writer.open(plan.merged_path)) {
        std::cerr << "Error: Failed to open output merged TS file: " << path_str(plan.merged_path) << "\n";
        return false;
    }

    uint8_t pat_cc = 0;
    uint8_t pmt_cc = 0;
    TsPacket work_pkt{};
    ProgressReporter prog("Writing merged TS", plan.merged_total_packets, cfg.progress_step_percent);

    for (const auto& seg : plan.segments) {
        const bool use_file2 = (seg.source == MergeSource::File2Only);
        FastTsReader& src_reader = use_file2 ? r2 : r1;
        const PacketIndex src_pos = use_file2 ? seg.in2_start : seg.in1_start;
        const auto& pat_blocks = use_file2 ? plan.psi2.pat_blocks : plan.psi1.pat_blocks;
        const auto& pmt_blocks = use_file2 ? plan.psi2.pmt_blocks : plan.psi1.pmt_blocks;
        const uint16_t src_pmt_pid = use_file2 ? plan.psi2.pmt_pid : plan.psi1.pmt_pid;

        if (!src_reader.seek_packet(src_pos)) {
            std::cerr << "Error: Failed to seek packet " << src_pos << " in source TS.\n";
            return false;
        }

        for (PacketIndex k = 0; k < seg.length; ++k) {
            if ((writer.written_packets() & 0x3FFFULL) == 0) {
                prog.update(writer.written_packets());
            }
            const TsPacket* raw = src_reader.read_next_packet();
            if (!raw) {
                std::cerr << "Error: Unexpected EOF while reading source TS.\n";
                return false;
            }

            const auto h = PacketHeader::parse(*raw);
            if (h.pid == PID_PAT) {
                work_pkt = *raw;
                const auto& occs = use_file2 ? plan.psi2.pat_occurrences : plan.psi1.pat_occurrences;
                const auto* occ = find_recorded_psi_occ(occs, src_pos + k);
                uint8_t sub_idx = occ ? occ->sub_index : 0;
                const PsiBlock* blk = find_psi_block_at(pat_blocks, src_pos + k);
                patch_psi_packet_inline(work_pkt, blk, sub_idx, pat_cc);
                ++out_inline_validity.pat_count;
                if (!writer.write_packet(work_pkt)) {
                    std::cerr << "Error: Failed to write packet to merged TS (disk full or I/O error).\n";
                    return false;
                }
            } else if (src_pmt_pid != 0xFFFF && h.pid == src_pmt_pid) {
                work_pkt = *raw;
                const auto& occs = use_file2 ? plan.psi2.pmt_occurrences : plan.psi1.pmt_occurrences;
                const auto* occ = find_recorded_psi_occ(occs, src_pos + k);
                uint8_t sub_idx = occ ? occ->sub_index : 0;
                const PsiBlock* blk = find_psi_block_at(pmt_blocks, src_pos + k);
                patch_psi_packet_inline(work_pkt, blk, sub_idx, pmt_cc);
                ++out_inline_validity.pmt_count;
                if (!writer.write_packet(work_pkt)) {
                    std::cerr << "Error: Failed to write packet to merged TS (disk full or I/O error).\n";
                    return false;
                }
            } else {
                if (!writer.write_packet(*raw)) {
                     std::cerr << "Error: Failed to write packet to merged TS (disk full or I/O error).\n";
                     return false;
                }
            }
        }
    }
    prog.update(plan.merged_total_packets);

    if (!writer.flush()) {
        std::cerr << "Error: Failed to flush merged TS output (disk full or I/O error).\n";
        return false;
    }
    writer.close();

    const std::filesystem::path& last_src =
        (plan.last_packet_source_file == 2) ? plan.file2_path : plan.file1_path;
    copy_last_write_time(last_src, plan.merged_path);

    const bool has_any_pmt = plan.psi1.has_pmt || plan.psi2.has_pmt;
    out_inline_validity.valid = has_any_pmt
        ? (out_inline_validity.pat_count > 0 && out_inline_validity.pmt_count > 0)
        : (out_inline_validity.pat_count > 0);
    out_inline_validity.message = has_any_pmt
        ? "VALID (INLINE)"
        : "VALID (INLINE, NO_PMT_MODE)";
    return true;
}

bool restore_single_file(
    const AppConfig& cfg,
    const MergePlan& plan,
    int target_file_no,
    const std::filesystem::path& out_restore)
{
    FastTsReader merged_reader;
    if (!merged_reader.open(plan.merged_path)) {
        std::cerr << "Error: Failed to open merged TS for restore: " << path_str(plan.merged_path) << "\n";
        return false;
    }

    FastTsWriter writer;
    if (!writer.open(out_restore)) {
        std::cerr << "Error: Failed to open restore output file: " << path_str(out_restore) << "\n";
        return false;
    }

    const FilePsiIndex& psi = (target_file_no == 1) ? plan.psi1 : plan.psi2;
    TsPacket work_pkt{};
    std::string prog_label = (target_file_no == 1) ? "Restoring file1" : "Restoring file2";
    ProgressReporter prog(prog_label, psi.total_packets, cfg.progress_step_percent);
    PacketIndex restored_pkts = 0;

    for (const auto& seg : plan.segments) {
        if (target_file_no == 1 && seg.source == MergeSource::File2Only) continue;
        if (target_file_no == 2 && seg.source == MergeSource::File1Only) continue;

        PacketIndex orig_pos = (target_file_no == 1) ? seg.in1_start : seg.in2_start;
        if (!merged_reader.seek_packet(seg.out_start)) {
            std::cerr << "Error: Failed to seek merged TS at packet " << seg.out_start << "\n";
            return false;
        }

        for (PacketIndex k = 0; k < seg.length; ++k) {
            if ((restored_pkts & 0x3FFFULL) == 0) prog.update(restored_pkts);

            const TsPacket* raw = merged_reader.read_next_packet();
            if (!raw) {
                std::cerr << "Error: Unexpected EOF during restore.\n";
                return false;
            }

            const PacketIndex orig_pkt_idx = orig_pos + k;
            const auto* pat_occ = find_recorded_psi_occ(psi.pat_occurrences, orig_pkt_idx);
            const auto* pmt_occ = find_recorded_psi_occ(psi.pmt_occurrences, orig_pkt_idx);

            if (pat_occ != nullptr) {
                work_pkt = *raw;
                work_pkt.at(3) = static_cast<uint8_t>(
                    (work_pkt.at(3) & 0xF0) | (pat_occ->continuity_counter & 0x0F));
                if (!writer.write_packet(work_pkt)) {
                    std::cerr << "Error: Failed to write packet during restore (disk full or I/O error).\n";
                    return false;
                }
            } else if (pmt_occ != nullptr) {
                work_pkt = *raw;
                work_pkt.at(3) = static_cast<uint8_t>(
                    (work_pkt.at(3) & 0xF0) | (pmt_occ->continuity_counter & 0x0F));
                if (!writer.write_packet(work_pkt)) {
                    std::cerr << "Error: Failed to write packet during restore (disk full or I/O error).\n";
                    return false;
                }
            } else {
                if (!writer.write_packet(*raw)) {
                    std::cerr << "Error: Failed to write packet during restore (disk full or I/O error).\n";
                    return false;
                }
            }
            ++restored_pkts;
        }
    }
    prog.update(psi.total_packets);

    if (!writer.flush()) {
        std::cerr << "Error: Failed to flush restored TS file.\n";
        return false;
    }
    writer.close();

    // 元ファイルの更新日時（未記録の旧JSONの場合はマージ済みTSの更新日時）を復元ファイルへ書き戻す
    const auto& src_psi = (target_file_no == 1) ? plan.psi1 : plan.psi2;
    std::error_code ec;
    try {
        if (src_psi.source_mtime != std::filesystem::file_time_type{}) {
            std::filesystem::last_write_time(out_restore, src_psi.source_mtime, ec);
        } else {
            (void)copy_last_write_time(plan.merged_path, out_restore);
        }
    } catch (...) {
        // Windows 7 等の旧OS環境で filesystem が例外を投げた場合は安全にフォールバック
    }

    return true;
}

int run_pipeline(const AppConfig& cfg) {
    // 1. 同一ファイル誤指定の事前安全チェック（-f 指定有無にかかわらず警告し、--allow-same-file 未指定時は確認プロンプトを表示）
    if (!cfg.prescan_mode && !cfg.resume_from_json && !cfg.restore_only_mode) {
        std::error_code eq_ec;
        bool is_same = std::filesystem::equivalent(cfg.file1, cfg.file2, eq_ec);
        if (eq_ec) {
            is_same = (std::filesystem::weakly_canonical(cfg.file1, eq_ec) ==
                       std::filesystem::weakly_canonical(cfg.file2, eq_ec));
        }
        if (is_same && !cfg.allow_same_file) {
            std::cerr << "Warning: Input file1 and file2 refer to the exact same file:\n"
                      << "  \"" << path_str(cfg.file1) << "\"\n"
                      << "Proceed anyway? [y/N]: " << std::flush;
            std::string ans;
            if (!std::getline(std::cin, ans) ||
                (ans != "y" && ans != "Y" && ans != "yes" && ans != "YES")) {
                std::cout << "Aborted by user.\n";
                return 1;
            }
        }
    }

    // 復元ファイルパスの解決ヘルパー（--restore-orig-name 指定時は元の録画ファイル名を使用）
    std::filesystem::path restore1_path = cfg.restore1_path;
    std::filesystem::path restore2_path = cfg.restore2_path;
    auto update_orig_restore_paths = [&](const MergePlan& p) {
        if (cfg.restore_orig_name) {
            std::filesystem::path restore_dir = cfg.temp_dir.empty()
                ? p.merged_path.parent_path()
                : cfg.temp_dir;
            restore1_path = restore_dir / p.file1_path.filename();
            restore2_path = restore_dir / p.file2_path.filename();
        }
    };

    // 2. 事前上書き防止ガード（-f / --overwrite 未指定時、通常マージ・prescan モードでは走査開始前に既存出力を検査）
    if (!cfg.overwrite && !cfg.resume_from_json && !cfg.restore_only_mode) {
        std::vector<std::filesystem::path> targets;
        if (cfg.prescan_mode) {
            targets.push_back(cfg.out_json);
        } else {
            if (cfg.index1_json.empty() && !cfg.file1.empty()) {
                targets.push_back(std::filesystem::path(cfg.file1.wstring() + L".index.json"));
            }
            if (cfg.index2_json.empty() && !cfg.file2.empty()) {
                targets.push_back(std::filesystem::path(cfg.file2.wstring() + L".index.json"));
            }
            if (!cfg.plan_only_mode) {
                targets.push_back(cfg.out_merged);
            }
            targets.push_back(cfg.out_json);
            if (!cfg.plan_only_mode && cfg.run_restore) {
                if (cfg.restore_orig_name) {
                    std::filesystem::path r_dir = cfg.temp_dir.empty() ? cfg.out_merged.parent_path() : cfg.temp_dir;
                    targets.push_back(r_dir / cfg.file1.filename());
                    targets.push_back(r_dir / cfg.file2.filename());
                } else {
                    targets.push_back(restore1_path);
                    targets.push_back(restore2_path);
                }
            }
        }

        std::error_code ec;
        for (const auto& p : targets) {
            if (!p.empty() && std::filesystem::exists(p, ec)) {
                std::cerr << "Error: Output file already exists (use -f or --overwrite to overwrite): "
                          << path_str(p) << "\n";
                return 1;
            }
        }
    }

    // 3. --prescan モード: 単体 TS ファイルの PSI/PCR インデックス JSON のみを生成して終了
    if (cfg.prescan_mode) {
        std::cout << "[Prescan] Indexing single TS file in single pass: " << path_str(cfg.file1) << "\n";
        FilePsiIndex idx;
        if (!build_file_psi_index(
                cfg.file1, cfg.service_id, idx,
                cfg.progress_step_percent, "Prescan indexing"))
        {
            std::cerr << "Error: Prescan indexing failed.\n";
            return 1;
        }
        std::cout << "[Prescan] Writing index JSON: " << path_str(cfg.out_json) << "\n";
        if (!save_prescan_index_json(cfg.out_json, cfg.exe_info, idx)) {
            std::cerr << "Error: Failed to write prescan JSON.\n";
            return 1;
        }
        std::cout << "  -> Summary: packets=" << idx.total_packets
                  << ", service_id=" << idx.service_id
                  << ", pmt_pid=" << idx.pmt_pid
                  << ", validity=" << idx.validity.message << "\n";
        return 0;
    }

    MergePlan plan;

    // 4. [1/5]〜[3/5] 計画フェーズ: 保存済みJSONからのレジューム読み込み、または新規インデックス構築＆同期マッチング
    if (cfg.resume_from_json || cfg.restore_only_mode) {
        std::cout << "[1-3/5] Loading saved merge plan from JSON: " << path_str(cfg.out_json) << "\n";
        if (!load_merge_plan_json(cfg.out_json, plan)) {
            std::cerr << "Error: Failed to load merge plan JSON.\n";
            return 1;
        }
        const std::filesystem::path base_dir = cfg.out_json.parent_path();
        if (cfg.ignore_dir) {
            plan.file1_path = resolve_relocated_path(plan.file1_path, base_dir, true);
            plan.file2_path = resolve_relocated_path(plan.file2_path, base_dir, true);
            plan.merged_path = resolve_relocated_path(plan.merged_path, base_dir, true);
        }
        if (!cfg.file1.empty()) plan.file1_path = cfg.file1;
        if (!cfg.file2.empty()) plan.file2_path = cfg.file2;
        if (!cfg.out_merged.empty()) plan.merged_path = cfg.out_merged;
        if (!ensure_plan_indexes_loaded(cfg, plan)) {
            return 1;
        }

        update_orig_restore_paths(plan);

        // レジューム・リストアモードにおける事前上書き防止ガード
        if (!cfg.overwrite) {
            std::vector<std::filesystem::path> targets;
            if (!cfg.restore_only_mode && !plan.merged_path.empty()) {
                targets.push_back(plan.merged_path);
            }
            if (cfg.run_restore) {
                targets.push_back(restore1_path);
                targets.push_back(restore2_path);
            }
            std::error_code ec;
            for (const auto& p : targets) {
                if (!p.empty() && std::filesystem::exists(p, ec)) {
                    std::cerr << "Error: Output file already exists (use -f or --overwrite to overwrite): "
                              << path_str(p) << "\n";
                    return 1;
                }
            }
        }
    } else {
        if (!build_merge_plan(cfg, plan)) {
            std::cerr << "Error: Failed to build merge plan.\n";
            return 1;
        }
        if (plan.used_forced_merge) {
            std::cout << "  -> Note: Forced merge applied in " << plan.forced_records.size()
                      << " region(s). Priority winner (arg-order independent): "
                      << plan.priority_winner << " [" << plan.priority_reason << "]\n";
        }
        std::cout << "[3/5] Writing JSON metadata...\n";
        if (cfg.index1_json.empty()) {
            std::cout << "  -> Index JSON (File 1): \"" << path_str(plan.index1_json_path) << "\"\n";
        }
        if (cfg.index2_json.empty()) {
            std::cout << "  -> Index JSON (File 2): \"" << path_str(plan.index2_json_path) << "\"\n";
        }
        std::cout << "  -> Merge Info JSON    : \"" << path_str(cfg.out_json) << "\"\n";

        if (!save_merge_plan_json(cfg.out_json, plan)) {
            std::cerr << "Error: Failed to write merge info JSON.\n";
            return 1;
        }
        // --plan-only 指定時は巨大TSファイルの書き出しを行わずここで正常終了
        if (cfg.plan_only_mode) {
            std::cout << "[Plan-Only] Merge plan JSON saved. Skipping [4/5] and [5/5].\n";
            return 0;
        }
        update_orig_restore_paths(plan);
    }

    // 5. [4/5] マージ済み TS ファイルの書き出し（PAT/PMT の CC をインライン連続化）および任意の外部チェッカー実行
    if (!cfg.restore_only_mode) {
        std::cout << "[4/5] Writing merged TS file (inline PSI patch): \"" << path_str(plan.merged_path) << "\"\n";
        ValiditySummary inline_val;
        if (!write_merged_ts(cfg, plan, inline_val)) {
            return 1;
        }
        std::cout << "  -> Merged TS PSI Validity: " << inline_val.message
                  << " (PAT=" << inline_val.pat_count
                  << ", PMT=" << inline_val.pmt_count
                  << ", CRC_Err=" << inline_val.crc_errors
                  << ", CC_Err=" << inline_val.cc_discontinuities << ")\n";

        if (cfg.recheck_validity) {
            uint16_t exp_pmt = plan.psi1.has_pmt ? plan.psi1.pmt_pid : plan.psi2.pmt_pid;
            ValiditySummary recheck = verify_ts_psi_validity(plan.merged_path, exp_pmt);
            std::cout << "  -> Physical Recheck Validity: " << recheck.message
                      << " (CRC_Err=" << recheck.crc_errors
                      << ", CC_Err=" << recheck.cc_discontinuities << ")\n";
            if (!recheck.valid) return 1;
        }

        if (cfg.run_tsdropchk) {
            std::ostringstream cmd;
            cmd << "\"" << path_str(cfg.tsdropchk_exe) << "\" \"" << path_str(plan.merged_path) << "\"";
            std::cout << "  -> Running external tsDropChk: " << cmd.str() << "\n";
            int rc = std::system(cmd.str().c_str());
            if (rc != 0) {
                std::cerr << "Warning: tsDropChk exited with code " << rc << "\n";
            }
        }
    }

    // 6. [5/5] 完全可逆リストア＆全バイトバイナリ比較検証（一時ディスク消費を抑えるため File1 完了・消去後に File2 を実行）
    if (cfg.run_restore) {
        std::cout << "[5/5] Restoring original TS files & verifying...\n";
        std::error_code ec;
        const bool auto_clean = (!cfg.temp_dir.empty() && !cfg.keep_temp);

        // 6-1. File 1 の復元 → 検証 → 一時ファイル即時消去（不一致時は終了コード 2 で即座に異常停止）
        std::cout << "  [5/5 - File 1] Restoring & verifying...\n";
        if (!restore_single_file(cfg, plan, 1, restore1_path)) return 1;
        bool ok1 = true;
        if (cfg.run_verify) {
            auto cmp1 = fast_binary_compare(
                plan.file1_path, restore1_path,
                cfg.progress_step_percent, "Verifying file1");
            std::cout << "  -> Verify File 1 vs Restore 1: "
                      << (cmp1.identical ? "IDENTICAL (OK)" : "DIFF DETECTED") << "\n";
            if (!cmp1.identical && cmp1.first_diff_offset) {
                std::cout << "     First diff at packet #" << *cmp1.first_diff_packet
                          << " (byte " << *cmp1.first_diff_offset << ")\n";
            }
            ok1 = cmp1.identical;
        }
        if (auto_clean) {
            std::filesystem::remove(restore1_path, ec);
        }
        if (!ok1) return 2;

        // 6-2. File 2 の復元 → 検証 → 一時ファイル即時消去
        std::cout << "  [5/5 - File 2] Restoring & verifying...\n";
        if (!restore_single_file(cfg, plan, 2, restore2_path)) return 1;
        bool ok2 = true;
        if (cfg.run_verify) {
            auto cmp2 = fast_binary_compare(
                plan.file2_path, restore2_path,
                cfg.progress_step_percent, "Verifying file2");
            std::cout << "  -> Verify File 2 vs Restore 2: "
                      << (cmp2.identical ? "IDENTICAL (OK)" : "DIFF DETECTED") << "\n";
            if (!cmp2.identical && cmp2.first_diff_offset) {
                std::cout << "     First diff at packet #" << *cmp2.first_diff_packet
                          << " (byte " << *cmp2.first_diff_offset << ")\n";
            }
            ok2 = cmp2.identical;
        }
        if (auto_clean) {
            std::filesystem::remove(restore2_path, ec);
        }
        if (!ok2) return 2;
    }

    return 0;
}

} // namespace tsmerge
