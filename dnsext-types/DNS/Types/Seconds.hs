{-# LANGUAGE GeneralizedNewtypeDeriving #-}

module DNS.Types.Seconds where

import DNS.Types.Imports
import DNS.Wire

newtype Seconds = Seconds Word32
    deriving (Eq, Ord, Enum, Num, Real, Integral, Bits)

instance Show Seconds where
    show (Seconds n) = show n ++ "(" ++ unit n ++ ")"
      where
        mul u k = if k == 1 then u else u ++ "s"
        unit i
            | i >= 86400 =
                let j = i `div` 86400
                 in show j ++ mul " day" j
            | i >= 3600 =
                let j = i `div` 3600
                 in show j ++ mul " hour" j
            | i >= 60 =
                let j = i `div` 60
                 in show j ++ mul " min" j
            | otherwise = mul "sec" i

putSeconds :: Seconds -> Builder ()
putSeconds (Seconds n) wbuf _ = put32 wbuf n

getSeconds :: Parser Seconds
getSeconds rbuf _ = Seconds <$> get32 rbuf

{- FOURMOLU_DISABLE -}
-- | Reading a TTL.  A value with the top bit set is read as zero (RFC 2181 Sec 8).
--
-- >>> ttl = runParser getTTL . runBuilder 4 . putSeconds
-- >>> ttl 0x7fffffff
-- Right 2147483647(24855 days)
-- >>> ttl 0x80000000
-- Right 0(secs)
getTTL :: Parser Seconds
getTTL rbuf ref = do
    ttl <- getSeconds rbuf ref
    return $ if ttl > 0x7fffffff then 0 else ttl
{- FOURMOLU_ENABLE -}
