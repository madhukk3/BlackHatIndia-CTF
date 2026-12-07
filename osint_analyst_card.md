# Writeup — Analyst Card #044

The card describes the intrusion later widely known as **Stuxnet**.

## Key clues

- **Flagged in June 2010 by a Belarus-based antivirus vendor** → VirusBlokAda, which discovered Stuxnet.
- **Spread mainly via USB flash drives** → Stuxnet famously jumped air-gapped networks through removable media.
- **Multiple zero-day privilege escalations** → Stuxnet used several previously unknown Windows vulnerabilities.
- **Drivers signed with certificates stolen from two hardware vendors** → stolen signing certificates from Realtek and JMicron were used for its drivers.
- **Targeted Siemens SIMATIC S7-315-2 and S7-417 controllers** → Stuxnet reprogrammed specific Siemens PLCs while showing operators normal/fake process values.
- **Sabotage at a uranium-enrichment site, destroying roughly 1,000 centrifuges** → the Natanz operation in Iran.
- **Internal files beginning with `~temp`** → the naming quirk behind the “Stuxnet” moniker.

## Flag construction

The required body format is:

```text
wormname_year
```

Using the lowercase common name and the year it was first identified:

```text
stuxnet_2010
```

Wrapped in the event’s flag format:

```text
BlackHatIndia{stuxnet_2010}
```
