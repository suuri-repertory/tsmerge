/**
 * @file ts_fast_io.cpp
 * @brief 64MB一括バッファリングI/O、高速バイナリ比較、ファイルタイムスタンプ操作の実装
 * @author Suuri Repertory (Author Hash: dff57054de7c)
 * @copyright Copyright (c) 2026 Suuri Repertory
 * @license MIT License (SPDX-License-Identifier: MIT)
 */

#include "ts_fast_io.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace tsmerge {

FastTsReader::~FastTsReader() {
    close();
}

bool FastTsReader::open(const std::filesystem::path& path) {
    close();
    std::error_code ec;
    auto file_size = std::filesystem::file_size(path, ec);
    if (ec || file_size < TS_PACKET_SIZE) {
        return false;
    }

    // 標準ストリームの内部小バッファを無効化し、64MB単位で直接OSとやり取りする
    ifs_.rdbuf()->pubsetbuf(nullptr, 0);
    ifs_.open(path, std::ios::binary);
    if (!ifs_.is_open()) {
        return false;
    }

    total_packets_ = file_size / TS_PACKET_SIZE;
    buffer_.resize(IO_BUFFER_PACKETS);
    buf_start_pkt_ = 0;
    buf_pkt_count_ = 0;
    current_pkt_idx_ = 0;

    return fill_buffer(0);
}

void FastTsReader::close() {
    if (ifs_.is_open()) {
        ifs_.close();
    }
    buffer_.clear();
    buffer_.shrink_to_fit();
    total_packets_ = 0;
    buf_start_pkt_ = 0;
    buf_pkt_count_ = 0;
    current_pkt_idx_ = 0;
}

bool FastTsReader::fill_buffer(PacketIndex target_pkt_idx) {
    if (!ifs_.is_open() || target_pkt_idx >= total_packets_) {
        buf_start_pkt_ = target_pkt_idx;
        buf_pkt_count_ = 0;
        return false;
    }

    // 前後どちらの走査（+1 / -1）でもキャッシュミスが連続しないよう、
    // 要求位置の少し手前（バッファの1/4分）から64MBを一括読み込みする
    const PacketIndex lookbehind = IO_BUFFER_PACKETS / 4;
    const PacketIndex start_pkt_idx = (target_pkt_idx > lookbehind)
        ? (target_pkt_idx - lookbehind)
        : 0;

    ifs_.clear();
    std::streamoff byte_offset =
        static_cast<std::streamoff>(start_pkt_idx * TS_PACKET_SIZE);
    ifs_.seekg(byte_offset, std::ios::beg);
    if (!ifs_) {
        return false;
    }

    PacketIndex remaining = total_packets_ - start_pkt_idx;
    PacketIndex to_read_pkts = std::min<PacketIndex>(remaining, IO_BUFFER_PACKETS);
    std::streamsize to_read_bytes =
        static_cast<std::streamsize>(to_read_pkts * TS_PACKET_SIZE);

    ifs_.read(reinterpret_cast<char*>(buffer_.data()), to_read_bytes);
    std::streamsize read_bytes = ifs_.gcount();
    buf_start_pkt_ = start_pkt_idx;
    buf_pkt_count_ = static_cast<PacketIndex>(read_bytes) / TS_PACKET_SIZE;
    return target_pkt_idx < (buf_start_pkt_ + buf_pkt_count_);
}

bool FastTsReader::seek_packet(PacketIndex pkt_idx) {
    if (pkt_idx >= total_packets_) {
        current_pkt_idx_ = total_packets_;
        return false;
    }
    current_pkt_idx_ = pkt_idx;
    if (pkt_idx >= buf_start_pkt_ &&
        pkt_idx < buf_start_pkt_ + buf_pkt_count_)
    {
        return true;
    }
    return fill_buffer(pkt_idx);
}

const TsPacket* FastTsReader::peek_packet() {
    if (current_pkt_idx_ >= total_packets_) {
        return nullptr;
    }
    if (current_pkt_idx_ < buf_start_pkt_ ||
        current_pkt_idx_ >= buf_start_pkt_ + buf_pkt_count_)
    {
        if (!fill_buffer(current_pkt_idx_)) {
            return nullptr;
        }
    }
    size_t idx_in_buf = static_cast<size_t>(current_pkt_idx_ - buf_start_pkt_);
    return &buffer_.at(idx_in_buf);
}

bool FastTsReader::advance(PacketIndex count) {
    if (current_pkt_idx_ + count > total_packets_) {
        current_pkt_idx_ = total_packets_;
        return false;
    }
    current_pkt_idx_ += count;
    return true;
}

const TsPacket* FastTsReader::read_next_packet() {
    const TsPacket* p = peek_packet();
    if (p) {
        ++current_pkt_idx_;
    }
    return p;
}

FastTsWriter::~FastTsWriter() {
    close();
}

bool FastTsWriter::open(const std::filesystem::path& path) {
    close();
    ofs_.rdbuf()->pubsetbuf(nullptr, 0);
    ofs_.open(path, std::ios::binary | std::ios::trunc);
    if (!ofs_.is_open()) {
        return false;
    }
    buffer_.resize(IO_BUFFER_PACKETS);
    buf_used_pkts_ = 0;
    written_packets_ = 0;
    return true;
}

bool FastTsWriter::write_packet(const TsPacket& pkt) {
    if (!ofs_.is_open()) return false;
    if (buf_used_pkts_ >= buffer_.size()) {
        if (!flush()) return false;
    }
    buffer_.at(buf_used_pkts_) = pkt;
    ++buf_used_pkts_;
    ++written_packets_;
    return true;
}

bool FastTsWriter::flush() {
    if (!ofs_.is_open()) return false;
    if (buf_used_pkts_ == 0) return true;
    std::streamsize bytes =
        static_cast<std::streamsize>(buf_used_pkts_ * TS_PACKET_SIZE);
    ofs_.write(reinterpret_cast<const char*>(buffer_.data()), bytes);
    if (!ofs_) return false;
    buf_used_pkts_ = 0;
    return true;
}

void FastTsWriter::close() {
    if (ofs_.is_open()) {
        flush();
        ofs_.close();
    }
    buffer_.clear();
    buffer_.shrink_to_fit();
}

namespace {

/**
 * @brief filesystem の file_time_type を ISO-8601 形式文字列とUNIXエポック秒へ変換する
 * @param[in]  ftime     変換対象のファイル時刻
 * @param[out] out_epoch 変換されたUNIXエポック秒
 * @return std::string ISO-8601形式の日時文字列 (YYYY-MM-DDTHH:MM:SS)
 */
std::string format_file_time_iso(std::filesystem::file_time_type ftime, int64_t& out_epoch) {
    using namespace std::chrono;
    auto sys_tp = clock_cast<system_clock>(ftime);
    out_epoch = duration_cast<seconds>(sys_tp.time_since_epoch()).count();
    std::time_t tt = system_clock::to_time_t(sys_tp);

    std::tm tm_local{};
#ifdef _WIN32
    localtime_s(&tm_local, &tt);
#else
    localtime_r(&tt, &tm_local);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_local, "%Y-%m-%dT%H:%M:%S");
    return oss.str();
}

/**
 * @brief 起動時の argv[0] および環境変数 PATH から実行バイナリ自身の正規化パスを解決する
 * @param[in] argv0 main関数の argv[0]
 * @return std::filesystem::path 解決された実行ファイルパス
 */
std::filesystem::path resolve_self_executable_path(const std::filesystem::path& argv0) {
    std::error_code ec;

    std::filesystem::path proc_exe("/proc/self/exe");
    if (std::filesystem::exists(proc_exe, ec)) {
        auto target = std::filesystem::read_symlink(proc_exe, ec);
        if (!ec && std::filesystem::exists(target, ec)) {
            return std::filesystem::weakly_canonical(target, ec);
        }
    }

    if (!argv0.empty()) {
        if (std::filesystem::exists(argv0, ec)) {
            return std::filesystem::weakly_canonical(argv0, ec);
        }
#ifdef _WIN32
        std::filesystem::path with_exe = argv0;
        if (with_exe.extension() != ".exe") {
            with_exe += ".exe";
            if (std::filesystem::exists(with_exe, ec)) {
                return std::filesystem::weakly_canonical(with_exe, ec);
            }
        }
#endif
    }

    const char* path_env = std::getenv("PATH");
    if (path_env && !argv0.empty()) {
        std::string paths(path_env);
#ifdef _WIN32
        constexpr char sep = ';';
#else
        constexpr char sep = ':';
#endif
        size_t start = 0;
        while (start <= paths.size()) {
            size_t end = paths.find(sep, start);
            std::string dir = (end == std::string::npos)
                ? paths.substr(start)
                : paths.substr(start, end - start);
            if (!dir.empty()) {
                std::filesystem::path cand = std::filesystem::path(dir) / argv0;
                if (std::filesystem::exists(cand, ec)) {
                    return std::filesystem::weakly_canonical(cand, ec);
                }
#ifdef _WIN32
                if (cand.extension() != ".exe") {
                    cand += ".exe";
                    if (std::filesystem::exists(cand, ec)) {
                        return std::filesystem::weakly_canonical(cand, ec);
                    }
                }
#endif
            }
            if (end == std::string::npos) break;
            start = end + 1;
        }
    }

    return argv0;
}

} // namespace

BinaryCompareResult fast_binary_compare(
    const std::filesystem::path& path1,
    const std::filesystem::path& path2,
    int progress_step,
    const std::string& progress_label,
    uint64_t max_report_diffs)
{
    BinaryCompareResult res;
    std::error_code ec1, ec2;
    res.file1_bytes = std::filesystem::file_size(path1, ec1);
    res.file2_bytes = std::filesystem::file_size(path2, ec2);
    if (ec1 || ec2) {
        res.identical = false;
        return res;
    }

    if (res.file1_bytes != res.file2_bytes) {
        res.identical = false;
    }

    std::ifstream f1;
    std::ifstream f2;
    f1.rdbuf()->pubsetbuf(nullptr, 0);
    f2.rdbuf()->pubsetbuf(nullptr, 0);
    f1.open(path1, std::ios::binary);
    f2.open(path2, std::ios::binary);
    if (!f1.is_open() || !f2.is_open()) {
        res.identical = false;
        return res;
    }

    std::vector<uint8_t> buf1(IO_BUFFER_BYTES);
    std::vector<uint8_t> buf2(IO_BUFFER_BYTES);

    uint64_t total_bytes = std::max(res.file1_bytes, res.file2_bytes);
    ProgressReporter prog(progress_label, total_bytes, progress_step);

    uint64_t offset = 0;
    while (true) {
        f1.read(reinterpret_cast<char*>(buf1.data()), static_cast<std::streamsize>(buf1.size()));
        f2.read(reinterpret_cast<char*>(buf2.data()), static_cast<std::streamsize>(buf2.size()));
        size_t r1 = static_cast<size_t>(f1.gcount());
        size_t r2 = static_cast<size_t>(f2.gcount());
        size_t common = std::min(r1, r2);

        // 高速パス: memcmp で64MBブロック全体が一括一致すれば1バイトずつの比較ループをスキップ
        if (common > 0) {
            if (std::memcmp(buf1.data(), buf2.data(), common) != 0) {
                for (size_t i = 0; i < common; ++i) {
                    if (buf1.at(i) != buf2.at(i)) {
                        if (!res.first_diff_offset) {
                            res.first_diff_offset = offset + i;
                            res.first_diff_packet = (offset + i) / TS_PACKET_SIZE;
                        }
                        ++res.diff_count;
                        if (res.diff_count >= max_report_diffs &&
                            res.file1_bytes == res.file2_bytes)
                        {
                            break;
                        }
                    }
                }
            }
        }

        if (r1 != r2) {
            uint64_t extra = (r1 > r2) ? (r1 - r2) : (r2 - r1);
            if (!res.first_diff_offset) {
                res.first_diff_offset = offset + common;
                res.first_diff_packet = (offset + common) / TS_PACKET_SIZE;
            }
            res.diff_count += extra;
        }

        offset += common;
        prog.update(offset);
        if (r1 == 0 && r2 == 0) break;
        if (res.diff_count >= max_report_diffs) break;
    }

    res.identical = (res.file1_bytes == res.file2_bytes) && (res.diff_count == 0);
    return res;
}

bool copy_last_write_time(
    const std::filesystem::path& src_file,
    const std::filesystem::path& dst_file)
{
    std::error_code ec;
    try {
        auto ftime = std::filesystem::last_write_time(src_file, ec);
        if (ec) return false;
        std::filesystem::last_write_time(dst_file, ftime, ec);
    } catch (...) {
        // Windows 7 等の旧OS環境で filesystem / clock_cast が例外を投げた場合は安全にフォールバック
    }
    return !ec;
}

ExecutableInfo collect_executable_info(const std::filesystem::path& argv0) {
    ExecutableInfo info;
    info.exe_path = argv0;
    info.build_timestamp = std::string(__DATE__) + " " + std::string(__TIME__);
    info.last_write_time_iso = "unknown";
    info.last_write_epoch_sec = 0;

    try {
        info.exe_path = resolve_self_executable_path(argv0);
        std::error_code ec;
        auto ftime = std::filesystem::last_write_time(info.exe_path, ec);
        if (!ec) {
            info.last_write_time_iso = format_file_time_iso(ftime, info.last_write_epoch_sec);
        }
    } catch (...) {
        // Windows 7 等の旧OS環境で filesystem / clock_cast が例外を投げた場合は安全にフォールバック
    }
    return info;
}

} // namespace tsmerge
