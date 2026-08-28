#include "vpn_frame.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
using kryptalink::FrameError;
using kryptalink::FrameErrorCode;
using kryptalink::MessageType;
using kryptalink::VpnFrame;

void require(bool condition, const std::string &message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

template <typename Function>
void requireFrameError(
    Function &&function,
    FrameErrorCode expected_code,
    const std::string &message)
{
    try
    {
        std::forward<Function>(function)();
    }
    catch (const FrameError &error)
    {
        require(error.code() == expected_code, message + ": wrong error code");
        require(std::string(error.what()).size() > 0,
                message + ": error message must not be empty");
        return;
    }

    throw std::runtime_error(message + ": no FrameError was thrown");
}

[[nodiscard]] VpnFrame exampleFrame()
{
    VpnFrame frame;
    frame.message_type = MessageType::Data;
    frame.session_id = 0x0102030405060708ULL;
    frame.sequence = 0x1112131415161718ULL;
    frame.payload = {0xaa, 0xbb};
    return frame;
}

void test_exact_network_byte_order()
{
    const std::vector<std::uint8_t> expected{
        0x4b, 0x52, 0x54, 0x4c,
        0x01, 0x01, 0x00, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x00, 0x02, 0x00, 0x00,
        0xaa, 0xbb,
    };

    require(kryptalink::serializeFrame(exampleFrame()) == expected,
            "serialized bytes must match the documented wire format");
}

void test_round_trip_preserves_frame()
{
    const VpnFrame expected = exampleFrame();
    const VpnFrame actual =
        kryptalink::parseFrame(kryptalink::serializeFrame(expected));

    require(actual == expected, "frame round trip must preserve every field");
}

void test_empty_keepalive_round_trip()
{
    VpnFrame expected;
    expected.message_type = MessageType::Keepalive;
    expected.session_id = 42;
    expected.sequence = 7;

    const std::vector<std::uint8_t> encoded =
        kryptalink::serializeFrame(expected);

    require(encoded.size() == kryptalink::kFrameHeaderSize,
            "an empty frame must contain only the fixed header");
    require(kryptalink::parseFrame(encoded) == expected,
            "an empty keepalive frame must round trip");
}

void test_maximum_payload_round_trip()
{
    VpnFrame expected;
    expected.session_id = 1;
    expected.sequence = 2;
    expected.payload.resize(kryptalink::kMaxFramePayloadSize, 0xa5);

    const std::vector<std::uint8_t> encoded =
        kryptalink::serializeFrame(expected);

    require(encoded.size() == kryptalink::kMaxFrameSize,
            "maximum payload must produce the maximum frame size");
    require(kryptalink::parseFrame(encoded) == expected,
            "maximum payload must round trip");
}

void test_serializer_rejects_unsupported_metadata()
{
    VpnFrame frame = exampleFrame();
    frame.version = 2;
    requireFrameError(
        [&frame] { static_cast<void>(kryptalink::serializeFrame(frame)); },
        FrameErrorCode::UnsupportedVersion,
        "serializer must reject an unsupported version");

    frame = exampleFrame();
    frame.message_type = static_cast<MessageType>(0xff);
    requireFrameError(
        [&frame] { static_cast<void>(kryptalink::serializeFrame(frame)); },
        FrameErrorCode::UnsupportedMessageType,
        "serializer must reject an unsupported message type");

    frame = exampleFrame();
    frame.flags = 1;
    requireFrameError(
        [&frame] { static_cast<void>(kryptalink::serializeFrame(frame)); },
        FrameErrorCode::UnsupportedFlags,
        "serializer must reject unsupported flags");
}

void test_serializer_rejects_oversized_payload()
{
    VpnFrame frame;
    frame.payload.resize(kryptalink::kMaxFramePayloadSize + 1);

    requireFrameError(
        [&frame] { static_cast<void>(kryptalink::serializeFrame(frame)); },
        FrameErrorCode::PayloadTooLarge,
        "serializer must reject an oversized payload");
}

void test_parser_rejects_every_truncated_header_size()
{
    const std::vector<std::uint8_t> valid =
        kryptalink::serializeFrame(exampleFrame());

    for (std::size_t size = 0; size < kryptalink::kFrameHeaderSize; ++size)
    {
        const std::span<const std::uint8_t> truncated(valid.data(), size);
        requireFrameError(
            [truncated] { static_cast<void>(kryptalink::parseFrame(truncated)); },
            FrameErrorCode::TruncatedHeader,
            "parser must reject every truncated header length");
    }
}

void test_parser_rejects_invalid_header_fields()
{
    const std::vector<std::uint8_t> valid =
        kryptalink::serializeFrame(exampleFrame());

    auto invalid = valid;
    invalid[0] ^= 0xffU;
    requireFrameError(
        [&invalid] { static_cast<void>(kryptalink::parseFrame(invalid)); },
        FrameErrorCode::InvalidMagic,
        "parser must reject invalid magic");

    invalid = valid;
    invalid[4] = 2;
    requireFrameError(
        [&invalid] { static_cast<void>(kryptalink::parseFrame(invalid)); },
        FrameErrorCode::UnsupportedVersion,
        "parser must reject an unsupported version");

    invalid = valid;
    invalid[5] = 0xff;
    requireFrameError(
        [&invalid] { static_cast<void>(kryptalink::parseFrame(invalid)); },
        FrameErrorCode::UnsupportedMessageType,
        "parser must reject an unsupported message type");

    invalid = valid;
    invalid[6] = 1;
    requireFrameError(
        [&invalid] { static_cast<void>(kryptalink::parseFrame(invalid)); },
        FrameErrorCode::UnsupportedFlags,
        "parser must reject unsupported flags");

    invalid = valid;
    invalid[27] = 1;
    requireFrameError(
        [&invalid] { static_cast<void>(kryptalink::parseFrame(invalid)); },
        FrameErrorCode::NonZeroReservedField,
        "parser must reject a nonzero reserved field");
}

void test_parser_rejects_inconsistent_lengths()
{
    const std::vector<std::uint8_t> valid =
        kryptalink::serializeFrame(exampleFrame());

    auto truncated_payload = valid;
    truncated_payload.pop_back();
    requireFrameError(
        [&truncated_payload] {
            static_cast<void>(kryptalink::parseFrame(truncated_payload));
        },
        FrameErrorCode::LengthMismatch,
        "parser must reject a truncated payload");

    auto trailing_data = valid;
    trailing_data.push_back(0);
    requireFrameError(
        [&trailing_data] {
            static_cast<void>(kryptalink::parseFrame(trailing_data));
        },
        FrameErrorCode::LengthMismatch,
        "parser must reject trailing bytes");

    const VpnFrame empty_frame;
    auto oversized_declaration = kryptalink::serializeFrame(empty_frame);
    constexpr std::uint16_t oversized =
        static_cast<std::uint16_t>(kryptalink::kMaxFramePayloadSize + 1);
    oversized_declaration[24] =
        static_cast<std::uint8_t>((oversized >> 8U) & 0xffU);
    oversized_declaration[25] = static_cast<std::uint8_t>(oversized & 0xffU);
    requireFrameError(
        [&oversized_declaration] {
            static_cast<void>(kryptalink::parseFrame(oversized_declaration));
        },
        FrameErrorCode::PayloadTooLarge,
        "parser must reject an oversized declared payload");
}

void test_parser_rejects_oversized_datagram()
{
    const std::vector<std::uint8_t> oversized(kryptalink::kMaxFrameSize + 1);

    requireFrameError(
        [&oversized] { static_cast<void>(kryptalink::parseFrame(oversized)); },
        FrameErrorCode::FrameTooLarge,
        "parser must reject an oversized datagram before deeper processing");
}
} // namespace

int main()
{
    try
    {
        test_exact_network_byte_order();
        test_round_trip_preserves_frame();
        test_empty_keepalive_round_trip();
        test_maximum_payload_round_trip();
        test_serializer_rejects_unsupported_metadata();
        test_serializer_rejects_oversized_payload();
        test_parser_rejects_every_truncated_header_size();
        test_parser_rejects_invalid_header_fields();
        test_parser_rejects_inconsistent_lengths();
        test_parser_rejects_oversized_datagram();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }

    std::cout << "All KryptaLink VPN frame tests passed.\n";
    return 0;
}
