"""
Words used to build passphrases such as "violet-anchor-47".

128 adjectives x 128 nouns x 100 numbers gives about 1.6 million passphrases,
roughly the same as a 6-digit code. Together with the attempt limit and the
120-second lifetime, that leaves a guesser almost no chance.
"""

ADJECTIVES = (
    "amber", "ancient", "arctic", "azure", "bold", "brave", "breezy", "bright",
    "brisk", "calm", "candid", "cheerful", "clever", "cobalt", "copper", "cosmic",
    "cozy", "crimson", "crisp", "curious", "dapper", "daring", "dazzling", "dusky",
    "eager", "early", "electric", "emerald", "epic", "fancy", "fearless", "fiery",
    "fluffy", "frosty", "fuzzy", "gentle", "giant", "gilded", "glad", "gleaming",
    "golden", "graceful", "grand", "green", "happy", "hazel", "hearty", "hidden",
    "honest", "humble", "icy", "indigo", "ivory", "jade", "jolly", "joyful",
    "keen", "kind", "lively", "lofty", "loyal", "lucky", "lunar", "magic",
    "mellow", "merry", "mighty", "misty", "modern", "mystic", "nimble", "noble",
    "olive", "orange", "pastel", "patient", "peaceful", "plucky", "polar", "polite",
    "proud", "purple", "quick", "quiet", "radiant", "rapid", "rare", "ready",
    "regal", "rosy", "royal", "rustic", "scarlet", "serene", "sharp", "shiny",
    "silent", "silver", "simple", "sleek", "smooth", "snowy", "solar", "sonic",
    "sparkling", "speedy", "spicy", "steady", "stellar", "sunny", "swift", "tidy",
    "tranquil", "trusty", "turquoise", "upbeat", "velvet", "violet", "vivid", "warm",
    "wild", "windy", "wise", "witty", "woolly", "young", "zealous", "zesty",
)

NOUNS = (
    "anchor", "apple", "arrow", "aurora", "badger", "bamboo", "banjo", "beacon",
    "beetle", "bison", "blossom", "breeze", "brook", "cactus", "canyon", "castle",
    "cedar", "cello", "citrus", "cliff", "clover", "comet", "compass", "coral",
    "cricket", "crystal", "cypress", "dolphin", "dragon", "dune", "eagle", "ember",
    "falcon", "feather", "fern", "fjord", "flame", "forest", "fox", "galaxy",
    "garden", "geyser", "glacier", "harbor", "hawk", "heron", "hill", "horizon",
    "island", "jaguar", "jasmine", "kayak", "kettle", "koala", "lagoon", "lantern",
    "lemon", "lily", "lotus", "lynx", "mango", "maple", "marble", "meadow",
    "meteor", "moose", "mountain", "nebula", "nectar", "oak", "ocean", "orchid",
    "otter", "owl", "panda", "panther", "parrot", "pebble", "pelican", "penguin",
    "pepper", "pine", "planet", "pony", "prairie", "puffin", "quartz", "rabbit",
    "raven", "reef", "river", "robin", "rocket", "saddle", "sail", "salmon",
    "sapphire", "sequoia", "shell", "sparrow", "spruce", "squirrel", "star", "stone",
    "summit", "sunset", "swan", "thistle", "thunder", "tiger", "timber", "topaz",
    "tulip", "tundra", "valley", "violin", "volcano", "walrus", "willow", "wolf",
    "zebra", "zephyr", "acorn", "basil", "birch", "canoe", "cobble", "daisy",
)
