/**
 * @file ts_pipeline.hpp
 * @brief マージ済みTSファイルのインラインPSI書き出し、元TSファイルの完全復元、および全体パイプライン実行
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include "ts_common.hpp"

namespace tsmerge {

/**
 * @brief マージ計画に基づき2つの入力TSからインラインPSI連続化済みのマージTSを書き出す
 * @param[in]  cfg                 アプリケーション実行設定
 * @param[in]  plan                構築済みマージ計画（セグメント一覧・外部PSIインデックスを含む）
 * @param[out] out_inline_validity 書き出し中に同時計測されたPSI連続性・パケット数サマリー
 * @return true  マージTS書き出し成功
 * @return false 入力ファイル読込失敗または出力ファイル書込失敗
 */
bool write_merged_ts(
    const AppConfig& cfg,
    const MergePlan& plan,
    ValiditySummary& out_inline_validity);

/**
 * @brief マージ済みTSと計画・外部インデックスから元の単一TSファイル（File 1 または File 2）を完全復元する
 * @param[in] cfg            アプリケーション実行設定
 * @param[in] plan           マージ計画（外部PSIインデックスロード済み）
 * @param[in] target_file_no 復元対象ファイル番号（1 または 2）
 * @param[in] out_restore    復元先ファイルパス
 * @return true  復元成功
 * @return false 読み込み・シーク・書き込みエラー
 */
bool restore_single_file(
    const AppConfig& cfg,
    const MergePlan& plan,
    int target_file_no,
    const std::filesystem::path& out_restore);

/**
 * @brief 指定モード（通常マージ / 事前スキャン / レジューム / リストアのみ）に応じた全体パイプラインを実行する
 * @param[in] cfg アプリケーション実行設定
 * @return int プロセス終了コード（0: 正常終了, 1以上: エラー）
 */
int run_pipeline(const AppConfig& cfg);

} // namespace tsmerge
