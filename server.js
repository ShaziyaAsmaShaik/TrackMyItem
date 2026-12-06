const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 5000;

// ==========================================
// MIDDLEWARE
// ==========================================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
    secret: process.env.SESSION_SECRET || 'trackmyitem-session-secret-change-this',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 24 * 60 * 60 * 1000
    }
}));

// ==========================================
// UPLOAD SETTINGS
// ==========================================

const uploadDirectory = path.join(__dirname, 'uploads');

if (!fs.existsSync(uploadDirectory)) {
    fs.mkdirSync(uploadDirectory, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDirectory);
    },
    filename: (req, file, cb) => {
        const uniqueName =
            Date.now() + '-' +
            Math.round(Math.random() * 1E9) +
            path.extname(file.originalname);

        cb(null, uniqueName);
    }
});

const upload = multer({
    storage,
    limits: {
        fileSize: 5 * 1024 * 1024
    },
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed.'));
        }
    }
});

// ==========================================
// MONGODB SCHEMAS
// ==========================================

const userSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true,
        trim: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true
    },
    password: {
        type: String,
        required: true
    },
    college: {
        type: String,
        required: true,
        trim: true
    },
    role: {
        type: String,
        enum: ['Student', 'Faculty'],
        default: 'Student'
    }
}, {
    timestamps: true
});

const itemSchema = new mongoose.Schema({
    type: {
        type: String,
        enum: ['Lost', 'Found'],
        required: true
    },
    itemName: {
        type: String,
        required: true,
        trim: true
    },
    description: {
        type: String,
        required: true,
        trim: true
    },
    date: {
        type: Date,
        required: true
    },
    location: {
        type: String,
        required: true,
        trim: true
    },
    photo: {
        type: String,
        default: ''
    },
    college: {
        type: String,
        required: true
    },
    createdBy: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User'
    },
    reportSource: {
        type: String,
        enum: ['Student', 'Guest'],
        default: 'Student'
    },
    guestName: {
        type: String,
        default: ''
    },
    guestPhone: {
        type: String,
        default: ''
    },
    status: {
        type: String,
        enum: ['Pending', 'Claimed', 'Returned'],
        default: 'Pending'
    }
}, {
    timestamps: true
});

const claimSchema = new mongoose.Schema({
    item: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'Item',
        required: true
    },
    student: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    message: {
        type: String,
        required: true,
        trim: true,
        maxlength: 1000
    },
    status: {
        type: String,
        enum: ['Pending', 'Approved', 'Rejected'],
        default: 'Pending'
    }
}, {
    timestamps: true
});

const User = mongoose.model('User', userSchema);
const Item = mongoose.model('Item', itemSchema);
const Claim = mongoose.model('Claim', claimSchema);

// ==========================================
// AUTHENTICATION MIDDLEWARE
// ==========================================

async function requireLogin(req, res, next) {
    try {
        if (!req.session.userId) {
            return res.status(401).json({
                message: 'Please login first.'
            });
        }

        const user = await User.findById(req.session.userId);

        if (!user) {
            req.session.destroy(() => {});
            return res.status(401).json({
                message: 'User session not found. Please login again.'
            });
        }

        req.user = user;
        next();

    } catch (error) {
        console.error('Authentication error:', error.message);
        res.status(500).json({
            message: 'Authentication failed.'
        });
    }
}

function requireStudent(req, res, next) {
    if (req.user.role !== 'Student') {
        return res.status(403).json({
            message: 'Student access only.'
        });
    }

    next();
}

function requireFaculty(req, res, next) {
    if (req.user.role !== 'Faculty') {
        return res.status(403).json({
            message: 'Faculty access only.'
        });
    }

    next();
}

// ==========================================
// REGISTRATION
// ==========================================

app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password, college } = req.body;

        if (!name || !email || !password || !college) {
            return res.status(400).json({
                message: 'Please fill all required fields.'
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        if (!cleanEmail.endsWith('@vvit.net')) {
            return res.status(400).json({
                message: 'Please use your approved college email.'
            });
        }

        if (password.length < 6) {
            return res.status(400).json({
                message: 'Password must contain at least 6 characters.'
            });
        }

        const existingUser = await User.findOne({
            email: cleanEmail
        });

        if (existingUser) {
            return res.status(409).json({
                message: 'Email already registered.'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        await User.create({
            name: name.trim(),
            email: cleanEmail,
            password: hashedPassword,
            college: college.trim(),
            role: 'Student'
        });

        res.status(201).json({
            message: 'Registration successful. Please login.'
        });

    } catch (error) {
        console.error('Registration error:', error.message);

        res.status(500).json({
            message: 'Unable to register.'
        });
    }
});

// ==========================================
// LOGIN
// ==========================================

async function loginWithRole(req, res, role) {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: 'Please enter email and password.'
            });
        }

        const user = await User.findOne({
            email: email.trim().toLowerCase(),
            role
        });

        if (!user) {
            return res.status(401).json({
                message: 'Invalid email or password.'
            });
        }

        const passwordMatches = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatches) {
            return res.status(401).json({
                message: 'Invalid email or password.'
            });
        }

        req.session.regenerate((error) => {
            if (error) {
                console.error('Session error:', error.message);

                return res.status(500).json({
                    message: 'Unable to create login session.'
                });
            }

            req.session.userId = user._id.toString();
            req.session.role = user.role;

            req.session.save((saveError) => {
                if (saveError) {
                    console.error('Session save error:', saveError.message);

                    return res.status(500).json({
                        message: 'Unable to save login session.'
                    });
                }

                res.json({
                    message: 'Login successful.',
                    role: user.role,
                    name: user.name,
                    college: user.college
                });
            });
        });

    } catch (error) {
        console.error('Login error:', error.message);

        res.status(500).json({
            message: 'Unable to login.'
        });
    }
}

app.post('/api/login', (req, res) => {
    loginWithRole(req, res, 'Student');
});

app.post('/api/faculty/login', (req, res) => {
    loginWithRole(req, res, 'Faculty');
});

// ==========================================
// CURRENT USER
// ==========================================

app.get('/api/me', requireLogin, (req, res) => {
    res.json({
        id: req.user._id,
        name: req.user.name,
        email: req.user.email,
        college: req.user.college,
        role: req.user.role
    });
});

// ==========================================
// LOGOUT
// ==========================================

app.post('/api/logout', requireLogin, (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            return res.status(500).json({
                message: 'Unable to logout.'
            });
        }

        res.clearCookie('connect.sid');

        res.json({
            message: 'Logged out successfully.'
        });
    });
});

// ==========================================
// STUDENT REPORTS AN ITEM
// ==========================================

app.post(
    '/api/items',
    requireLogin,
    requireStudent,
    (req, res, next) => {
        upload.single('photo')(req, res, (error) => {
            if (error) {
                return res.status(400).json({
                    message: error.message
                });
            }

            next();
        });
    },
    async (req, res) => {
        try {
            const {
                type,
                itemName,
                description,
                date,
                location
            } = req.body;

            const cleanType = String(type || '').trim();

            if (!['Lost', 'Found'].includes(cleanType)) {
                return res.status(400).json({
                    message: 'Item type must be Lost or Found.'
                });
            }

            if (
                !itemName?.trim() ||
                !description?.trim() ||
                !date ||
                !location?.trim()
            ) {
                return res.status(400).json({
                    message: 'Please fill all item details.'
                });
            }

            const parsedDate = new Date(date);

            if (Number.isNaN(parsedDate.getTime())) {
                return res.status(400).json({
                    message: 'Please enter a valid date.'
                });
            }

            const item = await Item.create({
                type: cleanType,
                itemName: itemName.trim(),
                description: description.trim(),
                date: parsedDate,
                location: location.trim(),
                photo: req.file
                    ? '/uploads/' + req.file.filename
                    : '',
                college: req.user.college,
                createdBy: req.user._id,
                reportSource: 'Student',
                status: 'Pending'
            });

            console.log(
                'New item saved:',
                item.itemName,
                '| Type:',
                item.type
            );

            res.status(201).json({
                message: cleanType + ' item reported successfully!',
                item
            });

        } catch (error) {
            console.error('Item report error:', error.message);

            res.status(500).json({
                message: 'Unable to submit item.'
            });
        }
    }
);

// ==========================================
// GUEST REPORTS LOST OR FOUND ITEMS
// NO LOGIN REQUIRED
// ==========================================

app.post(
    '/api/guest/items',
    (req, res, next) => {
        upload.single('photo')(req, res, (error) => {
            if (error) {
                return res.status(400).json({
                    message: error.message
                });
            }

            next();
        });
    },
    async (req, res) => {
        try {
            const {
                type,
                itemName,
                description,
                date,
                location,
                guestName,
                guestPhone
            } = req.body;

            const cleanType = String(type || '').trim();

            if (!['Lost', 'Found'].includes(cleanType)) {
                return res.status(400).json({
                    message: 'Choose Lost or Found.'
                });
            }

            if (
                !itemName?.trim() ||
                !description?.trim() ||
                !date ||
                !location?.trim() ||
                !guestName?.trim() ||
                !guestPhone?.trim()
            ) {
                return res.status(400).json({
                    message: 'Please fill all required fields.'
                });
            }

            const cleanPhone = guestPhone.replace(/[\s-]/g, '');

            if (!/^\+?[0-9]{10,15}$/.test(cleanPhone)) {
                return res.status(400).json({
                    message: 'Please enter a valid mobile number.'
                });
            }

            const parsedDate = new Date(date);

            if (Number.isNaN(parsedDate.getTime())) {
                return res.status(400).json({
                    message: 'Please enter a valid date.'
                });
            }

            const item = await Item.create({
                type: cleanType,
                itemName: itemName.trim(),
                description: description.trim(),
                date: parsedDate,
                location: location.trim(),
                photo: req.file
                    ? '/uploads/' + req.file.filename
                    : '',
                college: 'VVIT',
                reportSource: 'Guest',
                guestName: guestName.trim(),
                guestPhone: cleanPhone,
                status: 'Pending'
            });

            console.log(
                'Guest item saved:',
                item.itemName,
                '| Type:',
                item.type
            );

            res.status(201).json({
                message: cleanType + ' item reported successfully!',
                item: {
                    _id: item._id,
                    type: item.type,
                    itemName: item.itemName,
                    status: item.status
                }
            });

        } catch (error) {
            console.error('Guest report error:', error.message);

            res.status(500).json({
                message: 'Unable to submit guest report.'
            });
        }
    }
);

// ==========================================
// STUDENT SEARCHES ITEMS
// ==========================================

app.get(
    '/api/items',
    requireLogin,
    requireStudent,
    async (req, res) => {
        try {
            const { type, search } = req.query;

            const filter = {
                college: req.user.college
            };

            if (type && ['Lost', 'Found'].includes(type)) {
                filter.type = type;
            }

            if (search && search.trim()) {
                const searchRegex = new RegExp(
                    search.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
                    'i'
                );

                filter.$or = [
                    { itemName: searchRegex },
                    { description: searchRegex },
                    { location: searchRegex }
                ];
            }

            // Guest name and phone are private.
            const items = await Item.find(filter)
                .select('-guestName -guestPhone')
                .sort({ createdAt: -1 });

            res.json(items);

        } catch (error) {
            console.error('Search items error:', error.message);

            res.status(500).json({
                message: 'Unable to load items.'
            });
        }
    }
);

// ==========================================
// STUDENT SUBMITS A CLAIM
// ==========================================

app.post(
    '/api/items/:id/claims',
    requireLogin,
    requireStudent,
    async (req, res) => {
        try {
            const { message } = req.body;

            if (!mongoose.isValidObjectId(req.params.id)) {
                return res.status(400).json({
                    message: 'Invalid item ID.'
                });
            }

            if (!message || !message.trim()) {
                return res.status(400).json({
                    message: 'Please explain why this item belongs to you.'
                });
            }

            const item = await Item.findOne({
                _id: req.params.id,
                college: req.user.college
            });

            if (!item) {
                return res.status(404).json({
                    message: 'Item not found.'
                });
            }

            if (item.type !== 'Found') {
                return res.status(400).json({
                    message: 'Only Found items can be claimed.'
                });
            }

            if (
                item.createdBy &&
                item.createdBy.toString() === req.user._id.toString()
            ) {
                return res.status(403).json({
                    message: 'You cannot claim an item reported by you.'
                });
            }

            if (item.status !== 'Pending') {
                return res.status(400).json({
                    message: 'This item is no longer available for claims.'
                });
            }

            const existingClaim = await Claim.findOne({
                item: item._id,
                student: req.user._id,
                status: 'Pending'
            });

            if (existingClaim) {
                return res.status(409).json({
                    message: 'You already submitted a pending claim for this item.'
                });
            }

            const claim = await Claim.create({
                item: item._id,
                student: req.user._id,
                message: message.trim(),
                status: 'Pending'
            });

            res.status(201).json({
                message: 'Claim request submitted successfully!',
                claim
            });

        } catch (error) {
            console.error('Claim submission error:', error.message);

            res.status(500).json({
                message: 'Unable to submit claim.'
            });
        }
    }
);

// ==========================================
// STUDENT VIEWS THEIR CLAIM REQUESTS
// ==========================================

app.get(
    '/api/my-claims',
    requireLogin,
    requireStudent,
    async (req, res) => {
        try {
            const claims = await Claim.find({
                student: req.user._id
            })
                .populate('item')
                .sort({ createdAt: -1 });

            res.json(claims);

        } catch (error) {
            console.error('Student claims error:', error.message);

            res.status(500).json({
                message: 'Unable to load your claims.'
            });
        }
    }
);

// ==========================================
// FACULTY VIEWS ITEMS
// ==========================================

app.get(
    '/api/faculty/items',
    requireLogin,
    requireFaculty,
    async (req, res) => {
        try {
            const items = await Item.find({
                college: req.user.college
            }).sort({ createdAt: -1 });

            res.json(items);

        } catch (error) {
            console.error('Faculty items error:', error.message);

            res.status(500).json({
                message: 'Unable to load faculty items.'
            });
        }
    }
);

// ==========================================
// FACULTY UPDATES ITEM STATUS
// ==========================================

app.patch(
    '/api/faculty/items/:id/status',
    requireLogin,
    requireFaculty,
    async (req, res) => {
        try {
            const { status } = req.body;

            if (!['Pending', 'Claimed', 'Returned'].includes(status)) {
                return res.status(400).json({
                    message: 'Invalid item status.'
                });
            }

            if (!mongoose.isValidObjectId(req.params.id)) {
                return res.status(400).json({
                    message: 'Invalid item ID.'
                });
            }

            const item = await Item.findOneAndUpdate(
                {
                    _id: req.params.id,
                    college: req.user.college
                },
                {
                    $set: { status }
                },
                {
                    new: true,
                    runValidators: true
                }
            );

            if (!item) {
                return res.status(404).json({
                    message: 'Item not found.'
                });
            }

            res.json({
                message: 'Item status updated successfully.',
                item
            });

        } catch (error) {
            console.error('Item status error:', error.message);

            res.status(500).json({
                message: 'Unable to update item status.'
            });
        }
    }
);

// ==========================================
// FACULTY VIEWS CLAIM REQUESTS
// ==========================================

app.get(
    '/api/faculty/claims',
    requireLogin,
    requireFaculty,
    async (req, res) => {
        try {
            const claims = await Claim.find()
                .populate({
                    path: 'item',
                    match: {
                        college: req.user.college
                    }
                })
                .populate({
                    path: 'student',
                    select: 'name email college'
                })
                .sort({ createdAt: -1 });

            res.json(claims.filter(claim => claim.item));

        } catch (error) {
            console.error('Faculty claims error:', error.message);

            res.status(500).json({
                message: 'Unable to load claim requests.'
            });
        }
    }
);

// ==========================================
// FACULTY APPROVES OR REJECTS CLAIM
// ==========================================

app.patch(
    '/api/faculty/claims/:id',
    requireLogin,
    requireFaculty,
    async (req, res) => {
        try {
            const { status } = req.body;

            if (!['Approved', 'Rejected'].includes(status)) {
                return res.status(400).json({
                    message: 'Choose Approved or Rejected.'
                });
            }

            if (!mongoose.isValidObjectId(req.params.id)) {
                return res.status(400).json({
                    message: 'Invalid claim ID.'
                });
            }

            const claim = await Claim.findById(req.params.id)
                .populate('item');

            if (
                !claim ||
                !claim.item ||
                claim.item.college !== req.user.college
            ) {
                return res.status(404).json({
                    message: 'Claim not found in your college.'
                });
            }

            if (claim.status !== 'Pending') {
                return res.status(400).json({
                    message: 'This claim has already been reviewed.'
                });
            }

            if (status === 'Approved') {
                const itemId = claim.item._id;
                const photoPath = claim.item.photo;

                const deletedItem = await Item.findOneAndDelete({
                    _id: itemId,
                    college: req.user.college,
                    type: 'Found',
                    status: 'Pending'
                });

                if (!deletedItem) {
                    return res.status(409).json({
                        message: 'Item is no longer available.'
                    });
                }

                claim.status = 'Approved';
                await claim.save();

                await Claim.updateMany(
                    {
                        item: itemId,
                        _id: { $ne: claim._id },
                        status: 'Pending'
                    },
                    {
                        $set: { status: 'Rejected' }
                    }
                );

                if (photoPath) {
                    const filename = path.basename(photoPath);
                    const photoFile = path.join(
                        uploadDirectory,
                        filename
                    );

                    fs.unlink(photoFile, (error) => {
                        if (error && error.code !== 'ENOENT') {
                            console.error(
                                'Photo deletion error:',
                                error.message
                            );
                        }
                    });
                }

            } else {
                claim.status = 'Rejected';
                await claim.save();
            }

            res.json({
                message: status === 'Approved'
                    ? 'Claim approved. Item deleted successfully.'
                    : 'Claim rejected successfully.',
                claim: {
                    _id: claim._id,
                    status: claim.status
                }
            });

        } catch (error) {
            console.error('Claim review error:', error);

            res.status(500).json({
                message: 'Unable to review claim.'
            });
        }
    }
);

// ==========================================
// FACULTY MARKS ITEM AS RETURNED
// ==========================================

app.patch(
    '/api/faculty/claims/:id/returned',
    requireLogin,
    requireFaculty,
    async (req, res) => {
        try {
            if (!mongoose.isValidObjectId(req.params.id)) {
                return res.status(400).json({
                    message: 'Invalid claim ID.'
                });
            }

            const claim = await Claim.findById(req.params.id)
                .populate('item');

            if (
                !claim ||
                !claim.item ||
                claim.item.college !== req.user.college
            ) {
                return res.status(404).json({
                    message: 'Claim not found in your college.'
                });
            }

            if (claim.status !== 'Approved') {
                return res.status(400).json({
                    message: 'Only approved claims can be marked Returned.'
                });
            }

            const item = await Item.findOneAndUpdate(
                {
                    _id: claim.item._id,
                    college: req.user.college,
                    status: 'Claimed'
                },
                {
                    $set: { status: 'Returned' }
                },
                {
                    new: true
                }
            );

            if (!item) {
                return res.status(409).json({
                    message: 'Item cannot be marked as returned.'
                });
            }

            res.json({
                message: 'Item marked as Returned successfully.',
                item
            });

        } catch (error) {
            console.error('Return update error:', error.message);

            res.status(500).json({
                message: 'Unable to update returned status.'
            });
        }
    }
);

// ==========================================
// UNKNOWN API ROUTES
// ==========================================

app.use('/api', (req, res) => {
    res.status(404).json({
        message: 'API endpoint not found: ' +
            req.method + ' ' + req.originalUrl
    });
});

// ==========================================
// STATIC FILES
// ==========================================

app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// ERROR HANDLER
// ==========================================

app.use((error, req, res, next) => {
    console.error('Server error:', error.message);

    if (res.headersSent) {
        return next(error);
    }

    res.status(500).json({
        message: error.message || 'Internal server error.'
    });
});

// ==========================================
// CONNECT MONGODB AND START SERVER
// ==========================================

if (!process.env.MONGODB_URI) {
    console.error('MONGODB_URI is missing in your .env file.');
    process.exit(1);
}

mongoose.connect(process.env.MONGODB_URI)
    .then(() => {
        console.log('MongoDB Connected Successfully!');

        app.listen(PORT, () => {
            console.log(
                `TrackMyItem running at http://localhost:${PORT}`
            );
        });
    })
    .catch(error => {
        console.error(
            'MongoDB Connection Error:',
            error.message
        );
    });