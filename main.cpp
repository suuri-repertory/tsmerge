/**
 * @file main.cpp
 * @brief tsmerge CLI エントリポイントおよびコマンドライン引数解析
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_common.hpp"
#include "ts_fast_io.hpp"
#include "ts_pipeline.hpp"
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

/**
 * @brief 標準出力へコマンドライン使用方法およびオプション一覧を表示する
 * @param[in] prog 実行バイナリの表示名
 */
void print_usage(const std::string& prog) {
    std::cout
        << "Usage:\n"
        << "  " << prog << " <file1.ts> <file2.ts> [options]\n"
        << "  " << prog << " --prescan <file.ts> [-o <index.json>] [--progress <N>]\n"
        << "  " << prog << " --plan-only <file1.ts> <file2.ts> [--index1 <json>] [--index2 <json>]\n"
        << "  " << prog << " --resume-from-json <info.json> [-o <merged.ts>] [--progress <N>]\n"
        << "  " << prog << " --restore-only <info.json> [--temp-dir <dir>] [--progress <N>]\n\n"
        << "Options:\n"
        << "  -f, --overwrite             Overwrite existing output files without error\n"
        << "  -o <path>                   Output merged TS path (or JSON path in --prescan)\n"
        << "  --json <path>               Output/Input merge info JSON path\n"
        << "  --index1 <path>             Pre-scanned PSI index JSON for file1\n"
        << "  --index2 <path>             Pre-scanned PSI index JSON for file2\n"
        << "  --service-id <id>           Target MPEG-2 service_id (auto-detected by default)\n"
        << "  --progress <percent>        Print progress every N% (default: 20, 0 to disable)\n"
        << "  --temp-dir <dir>            Directory for temporary restored TS files\n"
        << "  --keep-temp                 Keep temporary restored files when --temp-dir is set\n"
        << "  --guard-tail                Drop oversized unaligned tail instead of appending\n"
        << "  --max-unaligned-ratio <r>   Tail guard threshold ratio (default: 0.30)\n"
        << "  --prescan                   Pre-scan a single TS and output .index.json only\n"
        << "  --plan-only                 Run matching & write JSON plans only (skip TS writing)\n"
        << "  --resume-from-json <json>   Resume TS writing & verification from merge plan JSON\n"
        << "  --restore-only <json>       Restore & verify original TS files from merged TS & JSON\n"
        << "  --no-restore                Skip [5/5] restore and verification step\n"
        << "  --restore-orig-name         Use original filenames when restoring TS files\n"
        << "  --no-verify                 Restore original files but skip binary comparison\n"
        << "  --recheck-validity          Re-read merged TS from disk to verify PSI validity\n"
        << "  --run-tsdropchk [exe]       Run external tsDropChkx64.exe on merged TS\n"
        << "  --ignore-dir                Ignore directory paths in JSON and match by filename\n"
        << "  --allow-same-file           Skip confirmation prompt when file1 and file2 are identical\n"
        << "  -h, --help                  Show this help message\n"
        << "  -v, --version               Show version information\n";
}

/**
 * @brief コマンドライン引数を解析して AppConfig 構造体を構築する
 * @param[in]  argc    引数の個数
 * @param[in]  argv    引数文字列配列
 * @param[out] out_cfg 解析結果の設定構造体
 * @return true  解析成功（または --help / --version 表示指示）
 * @return false 必須引数不足または不正なオプション指定
 */
bool parse_args(int argc, char** argv, tsmerge::AppConfig& out_cfg) {
    out_cfg.exe_info = tsmerge::collect_executable_info(argc > 0 ? argv[0] : "tsmerge");
    std::vector<std::string> positional;

    try {
        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "-h" || arg == "--help") {
                print_usage(tsmerge::APP_NAME);
                std::exit(0);
            } else if (arg == "-v" || arg == "--version") {
                std::exit(0);
            } else if (arg == "--prescan") {
                out_cfg.prescan_mode = true;
            } else if (arg == "--plan-only") {
                out_cfg.plan_only_mode = true;
            } else if (arg == "--resume-from-json") {
                if (i + 1 >= argc) return false;
                out_cfg.resume_from_json = true;
                out_cfg.out_json = argv[++i];
            } else if (arg == "--restore-only") {
                if (i + 1 >= argc) return false;
                out_cfg.restore_only_mode = true;
                out_cfg.out_json = argv[++i];
            } else if (arg == "-o") {
                if (i + 1 >= argc) return false;
                out_cfg.out_merged = argv[++i];
            } else if (arg == "--json") {
                if (i + 1 >= argc) return false;
                out_cfg.out_json = argv[++i];
            } else if (arg == "--index1") {
                if (i + 1 >= argc) return false;
                out_cfg.index1_json = argv[++i];
            } else if (arg == "--index2") {
                if (i + 1 >= argc) return false;
                out_cfg.index2_json = argv[++i];
            } else if (arg == "--service-id") {
                if (i + 1 >= argc) return false;
                size_t idx = 0;
                std::string val_str = argv[++i];
                out_cfg.service_id = static_cast<uint16_t>(std::stoul(val_str, &idx, 0));
                if (idx != val_str.size()) return false;
            } else if (arg == "--progress") {
                if (i + 1 >= argc) return false;
                size_t idx = 0;
                std::string val_str = argv[++i];
                out_cfg.progress_step_percent = std::stoi(val_str, &idx);
                if (idx != val_str.size() || out_cfg.progress_step_percent < 0) return false;
            } else if (arg == "--temp-dir") {
                if (i + 1 >= argc) return false;
                out_cfg.temp_dir = argv[++i];
            } else if (arg == "--keep-temp") {
                out_cfg.keep_temp = true;
            } else if (arg == "-f" || arg == "--overwrite") {
                out_cfg.overwrite = true;
            } else if (arg == "--ignore-dir") {
                out_cfg.ignore_dir = true;
            } else if (arg == "--allow-same-file") {
                out_cfg.allow_same_file = true;                
            } else if (arg == "--guard-tail") {
                out_cfg.guard_tail = true;
            } else if (arg == "--max-unaligned-ratio") {
                if (i + 1 >= argc) return false;
                size_t idx = 0;
                std::string val_str = argv[++i];
                out_cfg.max_unaligned_ratio = std::stod(val_str, &idx);
                if (idx != val_str.size()) return false;
            } else if (arg == "--restore-orig-name") {
                out_cfg.restore_orig_name = true;
            } else if (arg == "--no-restore") {
                out_cfg.run_restore = false;
            } else if (arg == "--no-verify") {
                out_cfg.run_verify = false;
            } else if (arg == "--recheck-validity") {
                out_cfg.recheck_validity = true;
            } else if (arg == "--run-tsdropchk") {
                out_cfg.run_tsdropchk = true;
                if (i + 1 < argc && argv[i + 1][0] != '-') {
                    out_cfg.tsdropchk_exe = argv[++i];
                }
            } else if (!arg.empty() && arg[0] == '-') {
                std::cerr << "Error: Unknown option: " << arg << "\n";
                return false;
            } else {
                positional.push_back(arg);
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "Error: Invalid argument value (" << e.what() << ")\n";
        return false;
    }

    if (out_cfg.prescan_mode) {
        if (positional.size() != 1) return false;
        out_cfg.file1 = positional.at(0);
        if (out_cfg.out_json.empty()) {
            if (!out_cfg.out_merged.empty()) {
                out_cfg.out_json = out_cfg.out_merged;
            } else {
                out_cfg.out_json = std::filesystem::path(out_cfg.file1.wstring() + L".index.json");
            }
        }
        return true;
    }

    if (out_cfg.resume_from_json || out_cfg.restore_only_mode) {
        if (positional.size() >= 1) out_cfg.file1 = positional.at(0);
        if (positional.size() >= 2) out_cfg.file2 = positional.at(1);
    } else {
        if (positional.size() != 2) return false;
        out_cfg.file1 = positional.at(0);
        out_cfg.file2 = positional.at(1);

        if (out_cfg.out_merged.empty()) {
            auto stem = out_cfg.file1.stem().wstring();
            auto parent = out_cfg.file1.parent_path();
            out_cfg.out_merged = parent / (stem + L".merged.ts");
        }
        if (out_cfg.out_json.empty()) {
            out_cfg.out_json = std::filesystem::path(out_cfg.out_merged.wstring() + L".info.json");
        }
    }

    std::filesystem::path base_for_restore = !out_cfg.out_merged.empty()
        ? out_cfg.out_merged
        : out_cfg.out_json.parent_path() / out_cfg.out_json.stem().stem();

    std::filesystem::path restore_dir = out_cfg.temp_dir.empty()
        ? base_for_restore.parent_path()
        : out_cfg.temp_dir;

    if (!restore_dir.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(restore_dir, ec);
    }

    if (!out_cfg.restore_orig_name) {
        std::wstring r_stem = base_for_restore.stem().wstring();
        out_cfg.restore1_path = restore_dir / (r_stem + L"_restore1.ts");
        out_cfg.restore2_path = restore_dir / (r_stem + L"_restore2.ts");
    }
    return true;
}

} // namespace

/**
 * @brief アプリケーションのエントリポイント
 * @param[in] argc コマンドライン引数の個数
 * @param[in] argv コマンドライン引数文字列配列
 * @return int 終了ステータス（0: 正常終了, 1以上: エラー）
 */
int main(int argc, char** argv) {
    // 起動時にプログラム名およびバージョン番号を最初に標準出力へ表示
    std::cout << tsmerge::APP_NAME << " version " << tsmerge::APP_VERSION
              << " (Suuri Repertory)\n";

    tsmerge::AppConfig cfg;
    if (!parse_args(argc, argv, cfg)) {
        print_usage(tsmerge::APP_NAME);
        return 1;
    }

    auto t_start = std::chrono::steady_clock::now();
    int rc = tsmerge::run_pipeline(cfg);
    auto t_end = std::chrono::steady_clock::now();

    double elapsed = std::chrono::duration<double>(t_end - t_start).count();
    if (rc == 0) {
        std::cout << "All tasks completed successfully.\n";
    } else {
        std::cerr << "Tasks finished with error code: " << rc << "\n";
    }
    std::cout << "Total elapsed time: " << elapsed << " sec\n";
    return rc;
}
