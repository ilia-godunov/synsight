# address-classification Specification

## Purpose
Decide what counts as an external destination, with documented defaults that the
caller can override by forcing ranges in or out.

## Requirements

### Requirement: External destination classification
The system SHALL classify a destination as external according to caller-driven
rules. By default, loopback, unspecified, link-local, broadcast, multicast,
RFC 1918 and ULA ranges are NOT external; the caller SHALL be able to force
specific ranges in or out, and a public unicast destination SHALL be external by
default.

#### Scenario: Default exclusion of reserved ranges
- **WHEN** a destination is loopback, unspecified, link-local, broadcast, multicast, RFC 1918 or ULA
- **THEN** it is not classified as external by default

#### Scenario: Public unicast is external by default
- **WHEN** a destination is public unicast
- **THEN** it is classified as external by default

#### Scenario: Caller forces a range in
- **WHEN** the caller forces a range into the external set
- **THEN** destinations in that range are classified as external regardless of the default

#### Scenario: Caller forces a range out
- **WHEN** the caller forces a range out of the external set
- **THEN** destinations in that range are not classified as external regardless of the default

#### Scenario: Classification applies to both IPv4 and IPv6
- **WHEN** a destination is IPv6 (including an IPv4-mapped address)
- **THEN** the classification rules apply consistently with the IPv4 equivalents of the reserved ranges

#### Scenario: First matching rule wins
- **WHEN** two caller rules cover the same destination with conflicting force directions
- **THEN** the rule that appears first in the caller's rule order decides the classification
