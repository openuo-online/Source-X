#pragma once

#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Strict numeric IPv4 only. All addresses and inclusive bounds are in host order.
class CIPLimitExemptions
{
    struct Range { uint32_t first, last; };
    std::vector<Range> _ranges;
    std::string _text;

    static std::string_view trim(std::string_view s)
    {
        const auto first = s.find_first_not_of(" \t");
        if (first == s.npos)
            return {};
        return s.substr(first, s.find_last_not_of(" \t") - first + 1);
    }

    static bool number(std::string_view s, uint32_t& value)
    {
        if (s.empty() || (s.size() > 1 && s.front() == '0'))
            return false;
        const auto end = s.data() + s.size();
        const auto result = std::from_chars(s.data(), end, value);
        return result.ec == std::errc{} && result.ptr == end;
    }

    static bool address(std::string_view s, uint32_t& ip)
    {
        ip = 0;
        for (int i = 0; i < 4; ++i)
        {
            const auto dot = s.find('.');
            uint32_t octet;
            if ((dot == s.npos) != (i == 3) || !number(s.substr(0, dot), octet) || octet > 255)
                return false;
            ip = (ip << 8) | octet;
            if (dot != s.npos)
                s.remove_prefix(dot + 1);
        }
        return true;
    }

    static bool parse(std::string_view s, Range& range)
    {
        const auto pos = s.find_first_of("-/");
        if (!address(trim(s.substr(0, pos)), range.first))
            return false;
        if (pos == s.npos)
            range.last = range.first;
        else if (s[pos] == '-')
        {
            if (!address(trim(s.substr(pos + 1)), range.last) || range.last < range.first)
                return false;
        }
        else
        {
            uint32_t prefix;
            if (!number(trim(s.substr(pos + 1)), prefix) || prefix == 0 || prefix > 32)
                return false;
            const uint32_t mask = UINT32_MAX << (32 - prefix);
            if ((range.first & mask) != range.first)
                return false;
            range.last = range.first | ~mask;
        }
        return range.first != 0 || range.last != UINT32_MAX;
    }

public:
    bool load(std::string_view input)
    {
        // An invalid replacement must not leave stale or partially accepted exemptions.
        _ranges.clear();
        _text.clear();
        auto rest = trim(input);
        if (rest.empty())
            return true;
        for (;;)
        {
            const auto comma = rest.find(',');
            Range range;
            if (!parse(rest.substr(0, comma), range))
            {
                _ranges.clear();
                return false;
            }
            _ranges.push_back(range);
            if (comma == rest.npos)
                break;
            rest.remove_prefix(comma + 1);
        }
        _text = input;
        return true;
    }

    const char* text() const { return _text.c_str(); }

    bool contains(uint32_t peer) const noexcept
    {
        for (const Range& range : _ranges)
            if (peer >= range.first && peer <= range.last)
                return true;
        return false;
    }
};
