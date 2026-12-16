/**
 * @file ts_json.hpp
 * @brief 単体PSIインデックスJSONおよびスリム化されたマージ計画JSONのシリアライズ・デシリアライズ
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#pragma once

#include "ts_common.hpp"
#include <filesystem>

namespace tsmerge {

/**
 * @brief 単体TSファイルのPSIインデックス情報（PAT/PMT出現位置・CC・ブロック情報）をJSONファイルへ保存する
 * @param[in] json_path 出力先インデックスJSONのファイルパス
 * @param[in] exe_info  実行バイナリ自身の監査メタデータ
 * @param[in] psi       保存対象のPSIインデックス構造体
 * @return true  保存成功
 * @return false ファイルオープン失敗または書き込みエラー
 */
bool save_prescan_index_json(
    const std::filesystem::path& json_path,
    const ExecutableInfo& exe_info,
    const FilePsiIndex& psi);

/**
 * @brief 外部インデックスJSONファイルを読み込み、FilePsiIndex 構造体を復元する
 * @param[in]  json_path 読み込むインデックスJSONのファイルパス
 * @param[out] out_psi   復元されたPSIインデックス構造体
 * @return true  読み込みおよびパース成功
 * @return false ファイルオープン失敗またはJSON構文エラー
 */
bool load_prescan_index_json(
    const std::filesystem::path& json_path,
    FilePsiIndex& out_psi);

/**
 * @brief マージ計画および復元用セグメント情報をスリム化されたJSONファイルへ保存する
 * @param[in] json_path 出力先マージ計画JSONのファイルパス
 * @param[in] plan      保存対象のマージ計画構造体
 * @return true  保存成功
 * @return false ファイルオープン失敗または書き込みエラー
 */
bool save_merge_plan_json(
    const std::filesystem::path& json_path,
    const MergePlan& plan);

/**
 * @brief マージ計画JSONファイルを読み込み、MergePlan 構造体を復元する
 * @param[in]  json_path 読み込むマージ計画JSONのファイルパス
 * @param[out] out_plan  復元されたマージ計画構造体（外部インデックスは呼び出し元またはロード時に解決）
 * @return true  読み込みおよびパース成功
 * @return false ファイルオープン失敗またはJSON構文エラー
 */
bool load_merge_plan_json(
    const std::filesystem::path& json_path,
    MergePlan& out_plan);

} // namespace tsmerge
