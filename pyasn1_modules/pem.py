#
# This file is part of pyasn1-modules software.
#
# Copyright (c) 2005-2020, Ilya Etingof <etingof@gmail.com>
# License: http://snmplabs.com/pyasn1/license.html
#
import base64

stSpam, stHam, stDump = 0, 1, 2


def _ensureText(data):
    if isinstance(data, bytes):
        return data.decode('iso-8859-1')
    return data


# The markers parameters is in form ('start1', 'stop1'), ('start2', 'stop2')...
# Return is (marker-index, substrate)
def readPemBlocksFromFile(fileObj, *markers):
    normalizedMarkers = [
        (_ensureText(start).strip(), _ensureText(stop).strip())
        for start, stop in markers
    ]
    startMarkers = {}
    for index, (startMarker, _) in enumerate(normalizedMarkers):
        startMarkers.setdefault(startMarker, index)

    idx = -1
    matchedIdx = -1
    stopMarker = None
    inHeader = False
    substrate = b''
    certLines = []
    state = stSpam
    while True:
        certLine = fileObj.readline()
        if not certLine:
            break
        rawLine = _ensureText(certLine)
        certLine = rawLine.strip()
        if state == stSpam:
            if certLine in startMarkers:
                certLines = []
                matchedIdx = startMarkers[certLine]
                stopMarker = normalizedMarkers[matchedIdx][1]
                inHeader = False
                state = stHam
                continue
        if state == stHam:
            if certLine == stopMarker:
                state = stDump
            elif certLine in startMarkers:
                certLines = []
                matchedIdx = startMarkers[certLine]
                stopMarker = normalizedMarkers[matchedIdx][1]
                inHeader = False
            elif not certLines:
                if not certLine:
                    inHeader = False
                elif inHeader and rawLine[:1] in (' ', '\t'):
                    continue
                elif ':' in certLine:
                    inHeader = True
                else:
                    certLines.append(certLine)
            elif certLine:
                certLines.append(certLine)
        if state == stDump:
            substrate = base64.b64decode(''.join(certLines).encode('ascii'))
            idx = matchedIdx
            break
    return idx, substrate


# Backward compatibility routine
def readPemFromFile(fileObj,
                    startMarker='-----BEGIN CERTIFICATE-----',
                    endMarker='-----END CERTIFICATE-----'):
    idx, substrate = readPemBlocksFromFile(fileObj, (startMarker, endMarker))
    return substrate


def readBase64fromText(text):
    if isinstance(text, bytes):
        return base64.b64decode(text)
    return base64.b64decode(text.encode('ascii'))


def readBase64FromFile(fileObj):
    return readBase64fromText(fileObj.read())
