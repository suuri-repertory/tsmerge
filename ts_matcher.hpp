/**
 * @file ts_matcher.hpp
 * @brief PCRアンカー同期および双方向一致展開による2つのTSストリーム比較・マージ計画構築
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include "ts_common.hpp"
#include <string>

namespace tsmerge {

/**
 * @brief 強制マージ（順序一意特定不能区間）における優先順位の判定結果
 */
struct ForcedPriorityDecision {
    bool file1_first = true;  ///< true の場合は file1 を先に配置、false の場合は file2 を先に配置
    std::string rule_name;    ///< 優先順位の決定に適用されたルール識別名
    std::string detail;       ///< 判定の根拠となった数値等の詳細情報
};

/**
 * @brief コマンドライン引数の指定順に依存しない決定論的ルールで強制マージ時の優先順序を決定する
 * @param[in] psi1 入力ファイル1のPSIインデックス情報
 * @param[in] psi2 入力ファイル2のPSIインデックス情報
 * @return ForcedPriorityDecision 優先されるファイルおよびその決定理由
 */
ForcedPriorityDecision decide_forced_priority_order(
    const FilePsiIndex& psi1,
    const FilePsiIndex& psi2);

/**
 * @brief 2つのTSファイルをPCRアンカー同期およびギャップ内探索によって比較し、マージ計画を構築する
 * @param[in]  cfg      アプリケーションの実行設定（入出力パスやオプション）
 * @param[out] out_plan 構築されたマージ計画（セグメント一覧・優先度情報・外部インデックス参照等）
 * @return true  マージ計画の構築に成功した場合
 * @return false 入力ファイルの読み込み失敗、または有効なパケットが存在しない場合
 */
bool build_merge_plan(
    const AppConfig& cfg,
    MergePlan& out_plan);

} // namespace tsmerge
